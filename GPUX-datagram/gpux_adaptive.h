#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <utility>

namespace rnetch::gpux {

// Aggregates only; the forwarding process never records game payloads here.
struct AdaptiveMetrics {
    std::uint64_t single{0};
    std::uint64_t dual{0};
    std::uint64_t triple{0};
    std::uint64_t wire_samples{0};
    std::uint64_t wire_misses{0};
    std::uint64_t source_misses{0};
    std::uint64_t predicted{0};
    std::uint64_t delay_alerts{0};
    std::uint64_t feedback_guard{0};
    std::uint64_t ambiguous{0};
    std::uint64_t reduced_misses{0};
    std::uint64_t budget_guard{0};
    std::uint64_t jitter_guard{0};
};

enum class FeedbackKind { SingleData, DoubleData, TripleData, Parity };

inline FeedbackKind data_kind(unsigned copies) {
    return copies == 1 ? FeedbackKind::SingleData :
           copies == 2 ? FeedbackKind::DoubleData : FeedbackKind::TripleData;
}

struct Protection {
    unsigned copies;
    bool predicted;
    bool feedback_guard;
    bool budget_guard{false};
    bool jitter_guard{false};
};

// A per-session feedback controller. Time is monotonic, in microseconds.
// Only server sends and authenticated ACK bitmaps are inputs. It cannot
// assume the raw DATA arrived: a repaired source sets the same ACK bit.
class AdaptiveFec {
public:
    explicit AdaptiveFec(bool predict = true) : predict_(predict) {}

    Protection choose(std::uint64_t now) {
        if (last_data_ && now - last_data_ > 2000000) {
            AdaptiveFec fresh(predict_);
            fresh.no_single_until_ = no_single_until_;
            fresh.triple_budget_ = triple_budget_;
            fresh.dual_budget_ = dual_budget_;
            *this = std::move(fresh);
        }
        if (last_data_ && now > last_data_ && now - last_data_ < 100000) {
            cadence_ += (static_cast<double>(now - last_data_) - cadence_) / 64.0;
        }
        last_data_ = now;
        const auto horizon = static_cast<std::uint64_t>(srtt_);
        const bool silent = !last_feedback_ || now - last_feedback_ >
            std::clamp<std::uint64_t>(horizon, 48000, 180000);
        if (silent || now < feedback_until_) {
            return {3, false, true};
        }
        if (triple_budget_) {
            return {3, false, false, true};
        }
        if (jittery_) {
            return {3, false, false, false, true};
        }
        // The forecast must cover the age of the last observed send. In
        // normal operation this is roughly one RTT, not one game tick.
        const auto ahead = std::max(horizon, now - last_sample_);
        const bool burst = predict_ && (now < burst_until_ || project(ahead) >= 0.12);
        if (samples_ < kWarmup || high_loss_ || now < safety_until_) {
            return {3, false, false};
        }
        if (burst) {
            return {3, true, false};
        }
        if (clean_ >= kCleanRun && slow_loss_ < 0.002 && pending_.size() < 32 &&
            now >= no_single_until_ && !dual_budget_) {
            return {1, false, false};
        }
        return {2, false, false, dual_budget_ != 0};
    }

    void sent(std::uint64_t seq, std::uint64_t now, FeedbackKind kind, AdaptiveMetrics& metrics) {
        if (kind == FeedbackKind::TripleData && triple_budget_) {
            --triple_budget_;
        } else if (kind != FeedbackKind::Parity && kind != FeedbackKind::SingleData && dual_budget_) {
            --dual_budget_;
        }
        if (pending_.size() == kLimit) {
            pending_.pop_front();
            uncertain(now, metrics);
        }
        pending_.push_back({seq, now, kind, false, false});
    }

    void acknowledge(std::uint64_t base, std::uint64_t bitmap, std::uint64_t next_seq,
                     std::uint64_t now, AdaptiveMetrics& metrics) {
        if (!(bitmap & 1) || base >= next_seq || pending_.empty()) {
            return;
        }
        // Fold out-of-order ACKs into the current window. Duplicate ACKs
        // must not add samples or keep an otherwise silent path alive.
        for (auto& p : pending_) {
            if (p.seq > base) {
                break;
            }
            const auto bit = base - p.seq;
            if (bit >= 64 || p.received || now < p.sent) {
                continue;
            }
            p.covered = true;
            if ((bitmap >> bit) & 1) {
                p.received = true;
                last_feedback_ = now;
                newest_confirmed_send_ = std::max(newest_confirmed_send_, p.sent);
                if (p.kind != FeedbackKind::Parity) {
                    observe_rtt(now - p.sent, now, metrics);
                }
            }
        }
        // Retire in send order, allowing time for reordering and for a
        // 9ms repair. A gap absent from every bitmap is not a measured loss.
        while (!pending_.empty()) {
            const auto p = pending_.front();
            const bool passed = newest_confirmed_send_ >= p.sent &&
                newest_confirmed_send_ - p.sent >= 18000;
            const bool outside = base >= p.seq && base - p.seq >= 64;
            if (!p.received && !passed && !outside) {
                break;
            }
            pending_.pop_front();
            if (!p.received && !p.covered) {
                uncertain(now, metrics);
                continue;
            }
            if (!p.received && p.kind != FeedbackKind::Parity) {
                ++metrics.source_misses;
                clean_ = 0;
                safety_until_ = now + 1100000;
                // Conservatively charge every unconfirmed downgraded source.
                // Pay in subsequent DATA packets, never in idle time or ACKs.
                // Multiple losses during the same RTT accumulate. A full
                // three-copy failure cannot be attributed to downshifting.
                if (p.kind != FeedbackKind::TripleData) {
                    ++metrics.reduced_misses;
                    auto& budget = p.kind == FeedbackKind::DoubleData || dual_budget_
                        ? triple_budget_ : dual_budget_;
                    budget = std::min(8 * kReserve, budget + kReserve);
                }
            }
            // Recovered DATA can never repair a missing parity. Parities
            // and deliberately unprotected DATA are uncensored link samples.
            if (p.kind == FeedbackKind::SingleData || p.kind == FeedbackKind::Parity) {
                observe_wire(p.sent, now, !p.received, metrics);
            }
        }
    }

    std::size_t pending_count() const { return pending_.size(); }

private:
    struct Probe {
        std::uint64_t seq, sent;
        FeedbackKind kind;
        bool received, covered;
    };
    static constexpr std::size_t kLimit = 192;
    static constexpr unsigned kWarmup = 128;
    static constexpr unsigned kCleanRun = 1024;
    static constexpr unsigned kReserve = 1536;
    // Two-state (quiet / burst) Markov filter. These are link model
    // parameters, not probabilities of successful game delivery.
    static constexpr double kPrior = 0.02;
    static constexpr double kQuietDrop = 0.003;
    static constexpr double kBurstDrop = 0.20;
    static constexpr double kCorrelationUs = 500000.0;

    double project(std::uint64_t delta) const {
        return kPrior + (bad_ - kPrior) * std::exp(-static_cast<double>(delta) / kCorrelationUs);
    }
    void uncertain(std::uint64_t now, AdaptiveMetrics& metrics) {
        ++metrics.ambiguous;
        clean_ = 0;
        feedback_until_ = now + 750000;
    }
    void observe_wire(std::uint64_t sent, std::uint64_t now, bool miss, AdaptiveMetrics& metrics) {
        ++metrics.wire_samples;
        metrics.wire_misses += miss;
        samples_ = std::min(samples_ + 1, kWarmup);
        clean_ = miss ? 0 : std::min(clean_ + 1, kCleanRun);
        slow_loss_ += (static_cast<double>(miss) - slow_loss_) / 192.0;
        if (slow_loss_ >= 0.032) {
            high_loss_ = true;
        } else if (slow_loss_ < 0.021) {
            high_loss_ = false;
        }
        if (predict_) {
            const auto prior = last_sample_ ? project(sent - last_sample_) : kPrior;
            const auto b = prior * (miss ? kBurstDrop : 1.0 - kBurstDrop);
            const auto g = (1.0 - prior) * (miss ? kQuietDrop : 1.0 - kQuietDrop);
            bad_ = b / (b + g);
            if (miss && project(now - sent) >= 0.12) {
                burst_until_ = now + 750000;
            }
            if (miss) {
                // Back-to-back misses indicate a recurring hazard even when
                // short-term signals go quiet. Keep a second copy through
                // the next quiet gap instead of immediately trusting one.
                if (last_miss_ && sent - last_miss_ <= 150000) {
                    no_single_until_ = now + 45000000;
                    burst_until_ = now + 950000;
                }
                last_miss_ = sent;
            }
        }
        last_sample_ = sent;
    }
    void observe_rtt(std::uint64_t us, std::uint64_t now, AdaptiveMetrics& metrics) {
        if (!us || us > 1500000) {
            return;
        }
        const auto sample = static_cast<double>(us);
        if (floor_ == 0) {
            floor_ = normal_ = srtt_ = sample;
        }
        srtt_ += (sample - srtt_) / 8.0;
        // Require independent observations above the recent jitter envelope.
        // Multiple sources reported by a single ACK cannot form a trend.
        const double excess = sample - normal_;
        if (predict_ && sample > floor_ + 9000.0 &&
            excess > std::max(6000.0, 3.0 * deviation_)) {
            if (now - last_late_ >= 4000) {
                if (now - last_late_ > 85000) {
                    late_ = 0;
                }
                last_late_ = now;
                if (++late_ >= 3 && now >= next_delay_alert_) {
                    burst_until_ = std::max(burst_until_, now + 500000);
                    next_delay_alert_ = now + 1500000;
                    ++metrics.delay_alerts;
                    late_ = 0;
                }
            }
        } else {
            late_ = 0;
        }
        deviation_ += (std::min(24000.0, std::abs(excess)) - deviation_) / 48.0;
        normal_ += std::clamp(excess, -40000.0, 40000.0) / 128.0;
        floor_ = std::min(sample, floor_ + (sample - floor_) / 256.0);
        // A late packet can still be ACKed by the client but discarded as
        // stale by the application queue. Protect jittery links even when
        // the loss estimator is zero. Use a smaller threshold at higher PPS.
        const double limit = std::clamp(cadence_ * 0.205, 2150.0, 3600.0);
        if (deviation_ > limit) {
            jittery_ = true;
        } else if (deviation_ < 0.72 * limit) {
            jittery_ = false;
        }
    }

    bool predict_;
    bool high_loss_{false}, jittery_{false};
    unsigned samples_{0}, clean_{0}, late_{0};
    unsigned triple_budget_{0}, dual_budget_{0};
    double slow_loss_{0.0}, bad_{kPrior}, srtt_{65000.0}, floor_{0.0};
    std::uint64_t last_data_{0}, last_feedback_{0}, last_sample_{0}, newest_confirmed_send_{0};
    double normal_{0.0}, deviation_{1000.0}, cadence_{15625.0};
    std::uint64_t last_late_{0}, feedback_until_{0}, safety_until_{0}, burst_until_{0}, next_delay_alert_{0};
    std::uint64_t last_miss_{0}, no_single_until_{0};
    std::deque<Probe> pending_;
};

} // namespace rnetch::gpux
