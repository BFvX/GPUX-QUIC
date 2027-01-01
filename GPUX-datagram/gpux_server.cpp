#ifndef _WIN32
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "gpux_protocol.h"
#include "gpux_handshake.h"
#include "gpux_adaptive.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <netdb.h>
#include <sys/epoll.h>
#include <unistd.h>

using SOCKET = int;
constexpr SOCKET INVALID_SOCKET = -1;
constexpr int SOCKET_ERROR = -1;
using SockLen = socklen_t;

int closesocket(SOCKET s) {
    return close(s);
}

int WSAGetLastError() {
    return errno;
}
#else
using SockLen = int;
#endif

namespace {

constexpr std::uint8_t kDownlinkFecK = 6;
constexpr std::uint8_t kDownlinkFecN = 7;
constexpr std::size_t kMaxFecDecodeGroups = 64;
constexpr std::size_t kMaxPendingFecRepeats = 16;
constexpr std::uint64_t kRepeatBurstBytes = 8192;
constexpr std::uint64_t kRepeatBytesPerSec = 96000;
constexpr std::uint64_t kAckMaxDelayUs = 5000;
constexpr std::uint64_t kAckMaxPendingPackets = 8;
constexpr std::uint8_t kFlowCloseRejectedRemote = 2;
constexpr std::uint8_t kFlowCloseFlowLimit = 3;
constexpr std::uint8_t kFlowCloseEgressFailed = 4;
#ifdef _WIN32
constexpr std::size_t kDefaultMaxFlows = FD_SETSIZE > 1 ? std::min<std::size_t>(60, FD_SETSIZE - 1) : 0;
#else
constexpr std::size_t kDefaultMaxFlows = 512;
#endif

#ifndef _WIN32
constexpr int kEpollMaxEvents = 128;
constexpr unsigned int kRecvmmsgBatch = 16;
constexpr unsigned int kSendmmsgBatch = 16;
int g_epoll_fd = -1;
std::set<SOCKET>* g_epoll_egress_sockets = nullptr;
#endif

struct FlowKey {
    std::uint64_t connection_id{0};
    std::uint32_t flow_id{0};

    bool operator==(const FlowKey& other) const {
        return connection_id == other.connection_id && flow_id == other.flow_id;
    }

    bool operator<(const FlowKey& other) const {
        if (connection_id != other.connection_id) {
            return connection_id < other.connection_id;
        }
        return flow_id < other.flow_id;
    }
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& key) const {
        const std::size_t left = std::hash<std::uint64_t>{}(key.connection_id);
        const std::size_t right = std::hash<std::uint32_t>{}(key.flow_id);
        return left ^ (right + 0x9e3779b9u + (left << 6) + (left >> 2));
    }
};

struct FlowState {
    FlowKey key;
    SOCKET egress_socket{INVALID_SOCKET};
    sockaddr_storage client_addr{};
    int client_addr_len{0};
    std::uint8_t path_id{0};
    std::uint64_t next_packet_seq{0};
    std::uint64_t last_activity_ms{0};
    std::string remote_text;
};

struct ReplayWindow {
    bool initialized{false};
    std::uint64_t max_seq{0};
    std::set<std::uint64_t> received;
    std::uint64_t duplicate_count{0};
    std::uint64_t gap_count{0};
};

struct RateWindow {
    std::uint64_t start_ms{0};
    std::uint64_t packets{0};
    std::uint64_t bytes{0};
};

struct FecGroupState {
    std::uint32_t group_id{0};
    std::uint8_t fec_k{0};
    std::uint8_t fec_n{0};
    std::uint64_t first_seen_us{0};
    std::vector<rnetch::gpux::FecSourcePacket> sources;
    rnetch::gpux::FecParityPayload parity;
    bool has_parity{false};
};

struct FecRepeat {
    std::uint64_t due_us{0};
    std::uint64_t expires_us{0};
    std::uint32_t group_id{0};
    std::uint8_t path_id{0};
    std::vector<rnetch::gpux::FecSourcePacket> sources;
};

struct SessionState {
    std::uint64_t connection_id{0};
    sockaddr_storage client_addr{};
    int client_addr_len{0};
    bool authorized{false};
    std::map<std::uint8_t, ReplayWindow> replay_by_path;
    RateWindow rate;
    std::uint64_t next_packet_seq{0};
    std::map<std::uint64_t, std::uint64_t> sent_times_ms;
    std::uint64_t last_ack_base{0};
    std::uint64_t last_ack_sent_us{0};
    std::uint64_t ack_pending_packets{0};
    std::uint64_t last_tunnel_send_us{0};
    std::uint32_t next_fec_group_id{1};
    std::uint32_t current_fec_group_id{0};
    std::uint64_t fec_encode_group_start_us{0};
    std::uint8_t fec_encode_path_id{0};
    std::vector<rnetch::gpux::FecSourcePacket> fec_encode_sources;
    std::optional<rnetch::gpux::AdaptiveFec> adaptive;
    bool fec_encode_repeat{true};
    std::deque<FecRepeat> fec_repeats;
    std::uint64_t repeat_credit{0};
    std::uint64_t repeat_credit_us{0};
    std::map<std::uint32_t, FecGroupState> fec_decode_groups;
    rnetch::gpux::AeadKey aead_key{};
    bool aead_key_ready{false};
    std::vector<unsigned char> client_hello;
    std::vector<unsigned char> server_hello;
    rnetch::gpux::TranscriptHash transcript{};
    std::uint64_t handshake_started_ms{0};
};

using FlowMap = std::unordered_map<FlowKey, FlowState, FlowKeyHash>;
using SocketFlowMap = std::unordered_map<SOCKET, FlowKey>;
using SessionMap = std::unordered_map<std::uint64_t, SessionState>;

struct ServerOptions {
    std::string listen_host{"0.0.0.0"};
    std::string listen_port{"40000"};
    bool exit_after_close{false};
    bool verbose_data{false};
    bool reject_special_remotes{false};
    std::uint64_t flow_idle_timeout_ms{45000};
    std::size_t max_flows{kDefaultMaxFlows};
    std::size_t max_tunnel_packet_size{1200};
    std::size_t max_inner_payload_size{65535};
    std::uint64_t metrics_interval_ms{1000};
    std::string token;
    std::uint64_t replay_window{4096};
    std::size_t max_flows_per_client{kDefaultMaxFlows};
    std::uint64_t max_packets_per_second{2000};
    std::uint64_t max_bytes_per_second{4 * 1024 * 1024};
    std::uint64_t downlink_deadline_ms{8};
    std::uint64_t pacing_interval_us{200};
    std::string encryption{"chacha20-poly1305"};
    std::uint64_t fec_level{0};
    std::uint64_t fec_downlink{0};
    std::uint64_t fec_downlink_k{kDownlinkFecK};
    std::uint64_t fec_group_max_us{2000};
    std::uint64_t fec_repeat_us{0};
    bool fec_adaptive{false};
    bool fec_burst_predict{true};
    std::uint64_t fec_min_copies{1};
    std::string token_env_var;
};

struct Metrics {
    rnetch::gpux::AdaptiveMetrics adaptive;
    std::uint64_t chlo_count{0};
    std::uint64_t flow_open_count{0};
    std::uint64_t flow_close_count{0};
    std::uint64_t flow_idle_close_count{0};
    std::uint64_t data_up_count{0};
    std::uint64_t data_down_count{0};
    std::uint64_t bytes_up{0};
    std::uint64_t bytes_down{0};
    std::uint64_t drop_count{0};
    std::uint64_t replay_drop_count{0};
    std::uint64_t auth_drop_count{0};
    std::uint64_t rate_drop_count{0};
    std::uint64_t stale_drop_count{0};
    std::uint64_t rejected_flow_count{0};
    std::uint64_t egress_error_count{0};
    std::uint64_t ack_sent_count{0};
    std::uint64_t ack_received_count{0};
    std::uint64_t sequence_gap_count{0};
    std::uint64_t rtt_sample_count{0};
    std::uint64_t latest_rtt_ms{0};
    std::uint64_t fec_sent_count{0};
    std::uint64_t fec_repeat_count{0};
    std::uint64_t fec_repeat_skipped{0};
    std::uint64_t fec_recovery_count{0};
    std::uint64_t fec_late_recovery_count{0};
};

struct PendingDownlinkSend {
    FlowKey flow_key;
    std::uint32_t flow_id{0};
    sockaddr_storage client_addr{};
    int client_addr_len{0};
    std::vector<unsigned char> outer;
    std::uint64_t packet_seq{0};
    std::uint64_t payload_size{0};
    std::uint64_t deadline_us{0};
    bool has_ack{false};
};

std::uint64_t now_ms() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

std::uint64_t now_us() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now).count());
}

std::uint32_t clamp_ttl_us(std::uint64_t ttl_us) {
    return static_cast<std::uint32_t>(
        std::min<std::uint64_t>(ttl_us, std::numeric_limits<std::uint32_t>::max()));
}

void usage() {
    std::cerr
        << "Usage: gpux_server.exe [--listen-host <ip>] [--listen-port <port>]\n"
        << "                       [--exit-after-close]\n"
        << "                       [--verbose-data [0|1]]\n"
        << "                       [--reject-special-remotes [0|1]]\n"
        << "                       [--flow-idle-timeout-ms <ms>]\n"
        << "                       [--max-flows <count>]\n"
        << "                       [--max-tunnel-packet-size <bytes>]\n"
        << "                       [--max-inner-payload-size <bytes>]\n"
        << "                       [--metrics-interval-ms <ms>]\n"
        << "                       [--token <token>]\n"
        << "                       [--token-env <env-var>]\n"
        << "                       [--replay-window <packets>]\n"
        << "                       [--max-flows-per-client <count>]\n"
        << "                       [--max-packets-per-second <pps>]\n"
        << "                       [--max-bytes-per-second <bytes>]\n"
        << "                       [--downlink-deadline-ms <ms>]\n"
        << "                       [--pacing-interval-us <us>]\n"
        << "                       [--fec-level <0|1>]\n"
        << "                       [--fec-downlink <0|1>]\n"
        << "                       [--fec-downlink-k <1..32; 1 = single-source parity>]\n"
        << "                       [--fec-group-max-us <us>]\n"
        << "                       [--fec-repeat-us <0|absolute age in us, k=1 only>]\n"
        << "                       [--fec-adaptive <0|1>] [--fec-burst-predict <0|1>]\n"
        << "                       [--fec-min-copies <1|2>]\n"
        << "                       [--encryption <plaintext|chacha20-poly1305>]" << std::endl;
}

bool encrypted_profile(const std::string& value) {
    return value == "chacha20-poly1305" || value == "encrypted";
}

bool valid_encryption_profile(const std::string& value) {
    return value == "plaintext" || encrypted_profile(value);
}

bool parse_u64(const char* text, std::uint64_t& out) {
    if (!text || !*text) {
        return false;
    }
    try {
        out = std::stoull(text, nullptr, 0);
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_size(const char* text, std::size_t& out) {
    std::uint64_t value = 0;
    if (!parse_u64(text, value)) {
        return false;
    }
    out = static_cast<std::size_t>(value);
    return true;
}

bool parse_bool_text(const char* text, bool& out) {
    if (!text || !*text) {
        return false;
    }
    std::string value(text);
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    if (value == "1" || value == "true" || value == "yes" || value == "on") {
        out = true;
        return true;
    }
    if (value == "0" || value == "false" || value == "no" || value == "off") {
        out = false;
        return true;
    }
    return false;
}

bool parse_optional_bool_arg(int argc, char** argv, int& i, bool& out) {
    if (i + 1 >= argc || std::string(argv[i + 1]).rfind("--", 0) == 0) {
        out = true;
        return true;
    }
    ++i;
    return parse_bool_text(argv[i], out);
}

bool read_env_var(const std::string& name, std::string& out) {
#ifdef _WIN32
    char* value = nullptr;
    std::size_t value_len = 0;
    if (_dupenv_s(&value, &value_len, name.c_str()) != 0 || !value) {
        return false;
    }
    out.assign(value, value + value_len - 1);
    std::free(value);
    return !out.empty();
#else
    const char* value = std::getenv(name.c_str());
    if (!value || !*value) {
        return false;
    }
    out = value;
    return true;
#endif
}

bool parse_args(int argc, char** argv, ServerOptions& options) {
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--listen-host" && i + 1 < argc) {
            options.listen_host = argv[++i];
        } else if (arg == "--listen-port" && i + 1 < argc) {
            options.listen_port = argv[++i];
        } else if (arg == "--exit-after-close") {
            options.exit_after_close = true;
        } else if (arg == "--verbose-data") {
            if (!parse_optional_bool_arg(argc, argv, i, options.verbose_data)) {
                return false;
            }
        } else if (arg == "--reject-special-remotes") {
            if (!parse_optional_bool_arg(argc, argv, i, options.reject_special_remotes)) {
                return false;
            }
        } else if (arg == "--flow-idle-timeout-ms" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.flow_idle_timeout_ms)) {
                return false;
            }
        } else if (arg == "--max-flows" && i + 1 < argc) {
            if (!parse_size(argv[++i], options.max_flows)) {
                return false;
            }
        } else if (arg == "--max-tunnel-packet-size" && i + 1 < argc) {
            if (!parse_size(argv[++i], options.max_tunnel_packet_size)) {
                return false;
            }
        } else if (arg == "--max-inner-payload-size" && i + 1 < argc) {
            if (!parse_size(argv[++i], options.max_inner_payload_size)) {
                return false;
            }
        } else if (arg == "--metrics-interval-ms" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.metrics_interval_ms)) {
                return false;
            }
        } else if (arg == "--token" && i + 1 < argc) {
            options.token = argv[++i];
        } else if (arg == "--token-env" && i + 1 < argc) {
            options.token_env_var = argv[++i];
        } else if (arg == "--replay-window" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.replay_window)) {
                return false;
            }
        } else if (arg == "--max-flows-per-client" && i + 1 < argc) {
            if (!parse_size(argv[++i], options.max_flows_per_client)) {
                return false;
            }
        } else if (arg == "--max-packets-per-second" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.max_packets_per_second)) {
                return false;
            }
        } else if (arg == "--max-bytes-per-second" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.max_bytes_per_second)) {
                return false;
            }
        } else if (arg == "--downlink-deadline-ms" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.downlink_deadline_ms)) {
                return false;
            }
        } else if (arg == "--pacing-interval-us" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.pacing_interval_us)) {
                return false;
            }
        } else if (arg == "--fec-level" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.fec_level) || options.fec_level > 1) {
                std::cerr << "unsupported fec level" << std::endl;
                return false;
            }
            options.fec_downlink = options.fec_level;
        } else if (arg == "--fec-downlink" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.fec_downlink) || options.fec_downlink > 1) {
                std::cerr << "unsupported fec downlink level" << std::endl;
                return false;
            }
        } else if (arg == "--fec-downlink-k" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.fec_downlink_k) ||
                options.fec_downlink_k < 1 ||
                options.fec_downlink_k > 32) {
                std::cerr << "unsupported fec downlink k" << std::endl;
                return false;
            }
        } else if (arg == "--fec-group-max-us" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.fec_group_max_us)) {
                std::cerr << "unsupported fec group max us" << std::endl;
                return false;
            }
        } else if (arg == "--fec-repeat-us" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.fec_repeat_us) || options.fec_repeat_us > 20000) {
                std::cerr << "unsupported fec repeat time" << std::endl;
                return false;
            }
        } else if (arg == "--fec-adaptive" && i + 1 < argc) {
            if (!parse_bool_text(argv[++i], options.fec_adaptive)) {
                std::cerr << "unsupported adaptive FEC flag" << std::endl;
                return false;
            }
        } else if (arg == "--fec-min-copies" && i + 1 < argc) {
            if (!parse_u64(argv[++i], options.fec_min_copies) ||
                options.fec_min_copies < 1 || options.fec_min_copies > 2) {
                std::cerr << "adaptive minimum must be one or two copies" << std::endl;
                return false;
            }
        } else if (arg == "--fec-burst-predict" && i + 1 < argc) {
            if (!parse_bool_text(argv[++i], options.fec_burst_predict)) {
                std::cerr << "unsupported burst prediction flag" << std::endl;
                return false;
            }
        } else if (arg == "--encryption" && i + 1 < argc) {
            options.encryption = argv[++i];
            std::transform(options.encryption.begin(), options.encryption.end(), options.encryption.begin(), [](unsigned char ch) {
                return static_cast<char>(std::tolower(ch));
            });
            if (!valid_encryption_profile(options.encryption)) {
                std::cerr << "unsupported encryption profile: " << options.encryption << std::endl;
                return false;
            }
        } else if (arg == "--help" || arg == "-h") {
            usage();
            return false;
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << std::endl;
            usage();
            return false;
        }
    }

    if (!options.fec_adaptive && options.fec_min_copies != 1) {
        std::cerr << "--fec-min-copies 2 requires adaptive mode" << std::endl;
        return false;
    }
    if (options.fec_adaptive && (!encrypted_profile(options.encryption) ||
        options.fec_repeat_us == 0 || options.fec_repeat_us > 15000)) {
        std::cerr << "Adaptive FEC requires GPUX/2 and a positive repeat age <=15000 us" << std::endl;
        return false;
    }
    if (options.fec_repeat_us != 0 &&
        (options.fec_downlink == 0 || options.fec_downlink_k != 1 ||
         options.fec_group_max_us == 0 || options.fec_group_max_us > 19000 ||
         options.fec_repeat_us < options.fec_group_max_us + 1000 ||
         options.fec_repeat_us / 1000 >= options.downlink_deadline_ms)) {
        std::cerr << "FEC repeat needs downlink K=1, positive group time, >=1ms spacing and time before deadline" << std::endl;
        return false;
    }
    if (!options.token_env_var.empty()) {
        if (!read_env_var(options.token_env_var, options.token)) {
            std::cerr << "Token environment variable is empty or missing: " << options.token_env_var << std::endl;
            return false;
        }
    }

    if (encrypted_profile(options.encryption) &&
        (!rnetch::gpux::valid_secure_token(options.token) || options.max_tunnel_packet_size < rnetch::gpux::kSecureHelloSize)) {
        std::cerr << "GPUX/2 requires a 64-hex random token and MTU >= 143; plaintext is explicit test mode only." << std::endl;
        return false;
    }

#ifdef _WIN32
    const std::size_t max_select_flows = FD_SETSIZE > 1 ? FD_SETSIZE - 1 : 0;
    if (options.max_flows > max_select_flows) {
        std::cerr << "Clamping --max-flows to select() limit: " << max_select_flows << std::endl;
        options.max_flows = max_select_flows;
    }
    if (options.max_flows_per_client > max_select_flows) {
        std::cerr << "Clamping --max-flows-per-client to select() limit: " << max_select_flows << std::endl;
        options.max_flows_per_client = max_select_flows;
    }
#endif
    if (options.max_tunnel_packet_size < rnetch::gpux::kOuterHeaderSize + rnetch::gpux::kAuthTagSize) {
        std::cerr << "--max-tunnel-packet-size is smaller than the GPUX outer header." << std::endl;
        return false;
    }
    return true;
}

void print_metrics(const Metrics& metrics, std::size_t active_flows) {
    std::cout << "METRICS"
              << " active_flows=" << active_flows
              << " chlo=" << metrics.chlo_count
              << " flow_open=" << metrics.flow_open_count
              << " flow_close=" << metrics.flow_close_count
              << " flow_idle_close=" << metrics.flow_idle_close_count
              << " data_up=" << metrics.data_up_count
              << " data_down=" << metrics.data_down_count
              << " bytes_up=" << metrics.bytes_up
              << " bytes_down=" << metrics.bytes_down
              << " drops=" << metrics.drop_count
              << " replay_drops=" << metrics.replay_drop_count
              << " auth_drops=" << metrics.auth_drop_count
              << " rate_drops=" << metrics.rate_drop_count
              << " stale_drops=" << metrics.stale_drop_count
              << " rejected_flows=" << metrics.rejected_flow_count
              << " egress_errors=" << metrics.egress_error_count
              << " ack_sent=" << metrics.ack_sent_count
              << " ack_received=" << metrics.ack_received_count
              << " sequence_gaps=" << metrics.sequence_gap_count
              << " loss_estimate_ppm=" << (metrics.data_up_count + metrics.sequence_gap_count == 0
                    ? 0
                    : (metrics.sequence_gap_count * 1000000) / (metrics.data_up_count + metrics.sequence_gap_count))
              << " rtt_samples=" << metrics.rtt_sample_count
              << " latest_rtt_ms=" << metrics.latest_rtt_ms
              << " fec_sent=" << metrics.fec_sent_count
              << " fec_repeated=" << metrics.fec_repeat_count
              << " fec_repeat_skipped=" << metrics.fec_repeat_skipped
              << " adaptive_1=" << metrics.adaptive.single
              << " adaptive_2=" << metrics.adaptive.dual
              << " adaptive_3=" << metrics.adaptive.triple
              << " predicted_3=" << metrics.adaptive.predicted
              << " delay_alerts=" << metrics.adaptive.delay_alerts
              << " feedback_guard=" << metrics.adaptive.feedback_guard
              << " wire_samples=" << metrics.adaptive.wire_samples
              << " wire_misses=" << metrics.adaptive.wire_misses
              << " source_misses=" << metrics.adaptive.source_misses
              << " ambiguous=" << metrics.adaptive.ambiguous
              << " reduced_misses=" << metrics.adaptive.reduced_misses
              << " budget_guard=" << metrics.adaptive.budget_guard
              << " jitter_guard=" << metrics.adaptive.jitter_guard
              << " fec_recovery=" << metrics.fec_recovery_count
              << " fec_late_recovery=" << metrics.fec_late_recovery_count
              << std::endl;
}

#ifndef _WIN32
bool set_socket_nonblocking(SOCKET s) {
    const int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
}

void set_epoll_registration_context(int epoll_fd, std::set<SOCKET>* egress_sockets) {
    g_epoll_fd = epoll_fd;
    g_epoll_egress_sockets = egress_sockets;
}

bool register_epoll_socket(SOCKET s) {
    if (g_epoll_fd < 0 || !g_epoll_egress_sockets) {
        return true;
    }
    if (g_epoll_egress_sockets->find(s) != g_epoll_egress_sockets->end()) {
        return true;
    }
    if (!set_socket_nonblocking(s)) {
        std::cerr << "failed to set nonblocking socket fd=" << s << " errno=" << errno << std::endl;
        return false;
    }

    epoll_event event{};
    event.events = EPOLLIN | EPOLLERR | EPOLLHUP;
    event.data.fd = s;
    if (epoll_ctl(g_epoll_fd, EPOLL_CTL_ADD, s, &event) != 0) {
        std::cerr << "epoll_ctl ADD failed fd=" << s << " errno=" << errno << std::endl;
        return false;
    }
    g_epoll_egress_sockets->insert(s);
    return true;
}

void unregister_epoll_socket(SOCKET s) {
    if (g_epoll_fd < 0 || !g_epoll_egress_sockets) {
        return;
    }
    auto it = g_epoll_egress_sockets->find(s);
    if (it == g_epoll_egress_sockets->end()) {
        return;
    }
    epoll_ctl(g_epoll_fd, EPOLL_CTL_DEL, s, nullptr);
    g_epoll_egress_sockets->erase(it);
}
#else
void set_epoll_registration_context(int, std::set<SOCKET>*) {}
bool register_epoll_socket(SOCKET) {
    return true;
}
void unregister_epoll_socket(SOCKET) {}
#endif

SOCKET create_bound_udp_socket(const std::string& host, const std::string& port) {
    addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    hints.ai_flags = AI_PASSIVE;

    addrinfo* result = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &result) != 0 || !result) {
        std::cerr << "getaddrinfo failed for listen address " << host << ":" << port << std::endl;
        return INVALID_SOCKET;
    }

    SOCKET s = INVALID_SOCKET;
    for (addrinfo* ai = result; ai; ai = ai->ai_next) {
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) {
            continue;
        }

        if (ai->ai_family == AF_INET6) {
            int off = 0;
            setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&off), sizeof(off));
        }

        if (bind(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0) {
            break;
        }

        closesocket(s);
        s = INVALID_SOCKET;
    }

    freeaddrinfo(result);
    return s;
}

SOCKET create_connected_udp_socket(const sockaddr* remote_addr) {
    const int addr_len = rnetch::gpux::sockaddr_length(remote_addr);
    if (addr_len == 0) {
        return INVALID_SOCKET;
    }

    SOCKET s = socket(remote_addr->sa_family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        return INVALID_SOCKET;
    }

    if (remote_addr->sa_family == AF_INET6) {
        int off = 0;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&off), sizeof(off));
    }

    if (connect(s, remote_addr, addr_len) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }

    return s;
}

bool is_special_remote_address(const sockaddr* remote_addr) {
    if (!remote_addr) {
        return true;
    }

    if (remote_addr->sa_family == AF_INET) {
        const auto* v4 = reinterpret_cast<const sockaddr_in*>(remote_addr);
        if (ntohs(v4->sin_port) == 0) {
            return true;
        }

        const std::uint32_t addr = ntohl(v4->sin_addr.s_addr);
        return
            (addr & 0xff000000u) == 0x00000000u || // 0.0.0.0/8
            (addr & 0xff000000u) == 0x0a000000u || // 10.0.0.0/8
            (addr & 0xffc00000u) == 0x64400000u || // 100.64.0.0/10
            (addr & 0xff000000u) == 0x7f000000u || // 127.0.0.0/8
            (addr & 0xffff0000u) == 0xa9fe0000u || // 169.254.0.0/16
            (addr & 0xfff00000u) == 0xac100000u || // 172.16.0.0/12
            (addr & 0xffff0000u) == 0xc0a80000u || // 192.168.0.0/16
            (addr & 0xffffff00u) == 0xc0000200u || // 192.0.2.0/24
            (addr & 0xfffe0000u) == 0xc6120000u || // 198.18.0.0/15
            (addr & 0xffffff00u) == 0xc6336400u || // 198.51.100.0/24
            (addr & 0xffffff00u) == 0xcb007100u || // 203.0.113.0/24
            (addr & 0xf0000000u) == 0xe0000000u || // 224.0.0.0/4
            (addr & 0xf0000000u) == 0xf0000000u;   // 240.0.0.0/4 and broadcast
    }

    if (remote_addr->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(remote_addr);
        if (ntohs(v6->sin6_port) == 0) {
            return true;
        }

        const auto* bytes = reinterpret_cast<const unsigned char*>(&v6->sin6_addr);
        const bool unspecified = std::all_of(bytes, bytes + 16, [](unsigned char byte) {
            return byte == 0;
        });
        const bool loopback = std::all_of(bytes, bytes + 15, [](unsigned char byte) {
            return byte == 0;
        }) && bytes[15] == 1;

        return unspecified ||
            loopback ||
            bytes[0] == 0xff || // multicast
            (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) || // link-local
            (bytes[0] & 0xfe) == 0xfc || // unique local
            (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0d && bytes[3] == 0xb8); // documentation
    }

    return true;
}

void close_flow(
    const FlowKey& key,
    FlowMap& flows,
    SocketFlowMap& socket_to_flow,
    Metrics& metrics,
    const char* reason) {
    auto it = flows.find(key);
    if (it == flows.end()) {
        return;
    }

    if (it->second.egress_socket != INVALID_SOCKET) {
        unregister_epoll_socket(it->second.egress_socket);
        socket_to_flow.erase(it->second.egress_socket);
        closesocket(it->second.egress_socket);
    }

    ++metrics.flow_close_count;
    if (std::string(reason ? reason : "") == "idle") {
        ++metrics.flow_idle_close_count;
    }

    std::cout << "FLOW_CLOSE conn=0x" << std::hex << key.connection_id << std::dec
              << " flow=" << key.flow_id
              << " reason=" << (reason ? reason : "unknown") << std::endl;
    flows.erase(it);
}

void close_connection(
    std::uint64_t connection_id,
    FlowMap& flows,
    SocketFlowMap& socket_to_flow,
    Metrics& metrics) {
    std::vector<FlowKey> closing;
    for (const auto& kv : flows) {
        if (kv.first.connection_id == connection_id) {
            closing.push_back(kv.first);
        }
    }
    for (const auto& key : closing) {
        close_flow(key, flows, socket_to_flow, metrics, "connection-close");
    }
}

void sweep_idle_flows(
    const ServerOptions& options,
    FlowMap& flows,
    SocketFlowMap& socket_to_flow,
    Metrics& metrics) {
    if (options.flow_idle_timeout_ms == 0) {
        return;
    }

    const std::uint64_t now = now_ms();
    std::vector<FlowKey> stale;
    for (const auto& kv : flows) {
        if (now > kv.second.last_activity_ms &&
            now - kv.second.last_activity_ms >= options.flow_idle_timeout_ms) {
            stale.push_back(kv.first);
        }
    }
    for (const auto& key : stale) {
        close_flow(key, flows, socket_to_flow, metrics, "idle");
    }
}

bool same_endpoint(const sockaddr_storage& left, int left_len, const sockaddr_storage& right, int right_len) {
    return left_len == right_len && memcmp(&left, &right, left_len) == 0;
}

int select_nfds(SOCKET tunnel_socket, const SocketFlowMap& socket_to_flow) {
#ifdef _WIN32
    (void)tunnel_socket;
    (void)socket_to_flow;
    return 0;
#else
    SOCKET max_fd = tunnel_socket;
    for (const auto& kv : socket_to_flow) {
        max_fd = std::max(max_fd, kv.first);
    }
    return max_fd + 1;
#endif
}

std::size_t count_connection_flows(const FlowMap& flows, std::uint64_t connection_id) {
    std::size_t count = 0;
    for (const auto& kv : flows) {
        if (kv.first.connection_id == connection_id) {
            ++count;
        }
    }
    return count;
}

void prune_sent_times(SessionState& session) {
    constexpr std::size_t kMaxTrackedPackets = 2048;
    while (session.sent_times_ms.size() > kMaxTrackedPackets) {
        session.sent_times_ms.erase(session.sent_times_ms.begin());
    }
}

void remember_sent_packet(SessionState& session, std::uint64_t packet_seq) {
    session.sent_times_ms[packet_seq] = now_ms();
    prune_sent_times(session);
}

bool replay_accept(ReplayWindow& replay, std::uint64_t packet_seq, std::uint64_t replay_window, Metrics& metrics) {
    const std::uint64_t window = std::max<std::uint64_t>(1, replay_window);

    if (!replay.initialized) {
        replay.initialized = true;
        replay.max_seq = packet_seq;
        replay.received.insert(packet_seq);
        return true;
    }

    if (packet_seq <= replay.max_seq) {
        if (replay.max_seq - packet_seq >= window || replay.received.find(packet_seq) != replay.received.end()) {
            ++replay.duplicate_count;
            ++metrics.replay_drop_count;
            ++metrics.drop_count;
            return false;
        }
    } else {
        if (packet_seq > replay.max_seq + 1) {
            const std::uint64_t gap = packet_seq - replay.max_seq - 1;
            replay.gap_count += gap;
            metrics.sequence_gap_count += gap;
        }
        replay.max_seq = packet_seq;
    }

    replay.received.insert(packet_seq);
    while (!replay.received.empty() && replay.max_seq - *replay.received.begin() >= window) {
        replay.received.erase(replay.received.begin());
    }
    return true;
}

void ack_snapshot(const ReplayWindow& replay, std::uint64_t& ack_base, std::uint64_t& ack_bitmap) {
    ack_base = replay.initialized ? replay.max_seq : 0;
    ack_bitmap = 0;
    if (!replay.initialized) {
        return;
    }
    for (std::uint64_t bit = 0; bit < 64; ++bit) {
        if (bit > ack_base) {
            break;
        }
        const std::uint64_t seq = ack_base - bit;
        if (replay.received.find(seq) != replay.received.end()) {
            ack_bitmap |= (std::uint64_t{1} << bit);
        }
    }
}

void observe_ack(SessionState& session, const rnetch::gpux::OuterPacket& packet, Metrics& metrics) {
    if (packet.packet_type != rnetch::gpux::PacketType::Ack && packet.ack_bitmap == 0) {
        return;
    }

    ++metrics.ack_received_count;
    session.last_ack_base = packet.ack_base;
    if (packet.ack_bitmap == 0) {
        return;
    }
    if (session.adaptive) {
        session.adaptive->acknowledge(packet.ack_base, packet.ack_bitmap,
            session.next_packet_seq, now_us(), metrics.adaptive);
    }

    const std::uint64_t now = now_ms();
    for (std::uint64_t bit = 0; bit < 64; ++bit) {
        if ((packet.ack_bitmap & (std::uint64_t{1} << bit)) == 0 || bit > packet.ack_base) {
            continue;
        }
        const std::uint64_t seq = packet.ack_base - bit;
        auto sent_it = session.sent_times_ms.find(seq);
        if (sent_it == session.sent_times_ms.end()) {
            continue;
        }
        metrics.latest_rtt_ms = now >= sent_it->second ? now - sent_it->second : 0;
        ++metrics.rtt_sample_count;
        session.sent_times_ms.erase(sent_it);
    }
}

void note_ack_pending(SessionState& session) {
    ++session.ack_pending_packets;
}

bool should_send_standalone_ack(const SessionState& session, bool force) {
    if (session.ack_pending_packets == 0) {
        return false;
    }

    const std::uint64_t now = now_us();
    return force ||
        session.ack_pending_packets >= kAckMaxPendingPackets ||
        session.last_ack_sent_us == 0 ||
        now - session.last_ack_sent_us >= kAckMaxDelayUs;
}

void mark_ack_sent(SessionState& session) {
    session.ack_pending_packets = 0;
    session.last_ack_sent_us = now_us();
}

bool rate_allow(SessionState& session, std::uint64_t bytes, const ServerOptions& options, Metrics& metrics) {
    const std::uint64_t now = now_ms();
    if (session.rate.start_ms == 0 || now - session.rate.start_ms >= 1000) {
        session.rate.start_ms = now;
        session.rate.packets = 0;
        session.rate.bytes = 0;
    }

    const bool packet_limited =
        options.max_packets_per_second > 0 && session.rate.packets + 1 > options.max_packets_per_second;
    const bool byte_limited =
        options.max_bytes_per_second > 0 && session.rate.bytes + bytes > options.max_bytes_per_second;
    if (packet_limited || byte_limited) {
        ++metrics.rate_drop_count;
        ++metrics.drop_count;
        return false;
    }

    ++session.rate.packets;
    session.rate.bytes += bytes;
    return true;
}

SessionState* find_authorized_session(
    SessionMap& sessions,
    std::uint64_t connection_id,
    const sockaddr_storage& client_addr,
    int client_addr_len,
    Metrics& metrics) {
    auto session_it = sessions.find(connection_id);
    if (session_it == sessions.end() || !session_it->second.authorized) {
        ++metrics.auth_drop_count;
        ++metrics.drop_count;
        std::cerr << "DROP packet before authorized CHLO conn=0x" << std::hex << connection_id << std::dec << std::endl;
        return nullptr;
    }
    if (!same_endpoint(session_it->second.client_addr, session_it->second.client_addr_len, client_addr, client_addr_len)) {
        ++metrics.auth_drop_count;
        ++metrics.drop_count;
        std::cerr << "DROP packet from unexpected client endpoint conn=0x" << std::hex << connection_id << std::dec << std::endl;
        return nullptr;
    }
    return &session_it->second;
}

bool encode_session_packet(
    const ServerOptions& options,
    const SessionState& session,
    rnetch::gpux::PacketType packet_type,
    std::uint8_t path_id,
    std::uint64_t packet_seq,
    std::uint64_t ack_base,
    std::uint64_t ack_bitmap,
    const std::vector<unsigned char>& payload,
    std::vector<unsigned char>& out,
    std::string& error,
    std::uint32_t fec_group_id = 0,
    std::uint8_t fec_k = 0,
    std::uint8_t fec_n = 0,
    std::uint8_t fec_index = 0) {
    if (encrypted_profile(options.encryption)) {
        if (!session.aead_key_ready) {
            error = "missing cached session key";
            return false;
        }
        return rnetch::gpux::encode_protected_outer_packet_with_fec(
            packet_type,
            path_id,
            session.connection_id,
            packet_seq,
            ack_base,
            ack_bitmap,
            fec_group_id,
            fec_k,
            fec_n,
            fec_index,
            session.aead_key,
            payload,
            out,
            &error,
            1);
    }

    out = rnetch::gpux::encode_outer_packet_with_fec(
        packet_type,
        path_id,
        session.connection_id,
        packet_seq,
        ack_base,
        ack_bitmap,
        fec_group_id,
        fec_k,
        fec_n,
        fec_index,
        payload);
    return true;
}

bool send_ack_packet(
    SOCKET tunnel_socket,
    const ServerOptions& options,
    SessionState& session,
    std::uint8_t path_id,
    Metrics& metrics) {
    std::uint64_t ack_base = 0;
    std::uint64_t ack_bitmap = 0;
    auto replay_it = session.replay_by_path.find(path_id);
    if (replay_it != session.replay_by_path.end()) {
        ack_snapshot(replay_it->second, ack_base, ack_bitmap);
    }

    const std::uint64_t seq = session.next_packet_seq++;
    std::vector<unsigned char> packet;
    std::string error;
    if (!encode_session_packet(
            options,
            session,
            rnetch::gpux::PacketType::Ack,
            path_id,
            seq,
            ack_base,
            ack_bitmap,
            {},
            packet,
            error)) {
        ++metrics.drop_count;
        std::cerr << "DROP failed to encode ACK: " << error << std::endl;
        return false;
    }

    const int sent = sendto(
        tunnel_socket,
        reinterpret_cast<const char*>(packet.data()),
        static_cast<int>(packet.size()),
        0,
        reinterpret_cast<const sockaddr*>(&session.client_addr),
        session.client_addr_len);
    if (sent == SOCKET_ERROR) {
        ++metrics.drop_count;
        return false;
    }

    ++metrics.ack_sent_count;
    mark_ack_sent(session);
    return true;
}

bool send_flow_close_packet(
    SOCKET tunnel_socket,
    const ServerOptions& options,
    SessionState& session,
    std::uint8_t path_id,
    std::uint32_t flow_id,
    std::uint8_t reason,
    Metrics& metrics,
    const char* detail) {
    std::uint64_t ack_base = 0;
    std::uint64_t ack_bitmap = 0;
    auto replay_it = session.replay_by_path.find(path_id);
    if (replay_it != session.replay_by_path.end()) {
        ack_snapshot(replay_it->second, ack_base, ack_bitmap);
    }

    const std::uint64_t seq = session.next_packet_seq++;
    std::vector<unsigned char> packet;
    std::string error;
    const auto payload = rnetch::gpux::encode_flow_close_payload(flow_id, reason);
    if (!encode_session_packet(
            options,
            session,
            rnetch::gpux::PacketType::FlowClose,
            path_id,
            seq,
            ack_base,
            ack_bitmap,
            payload,
            packet,
            error)) {
        ++metrics.drop_count;
        std::cerr << "DROP failed to encode FLOW_CLOSE: " << error << std::endl;
        return false;
    }

    const int sent = sendto(
        tunnel_socket,
        reinterpret_cast<const char*>(packet.data()),
        static_cast<int>(packet.size()),
        0,
        reinterpret_cast<const sockaddr*>(&session.client_addr),
        session.client_addr_len);
    if (sent == SOCKET_ERROR) {
        ++metrics.drop_count;
        return false;
    }

    session.last_tunnel_send_us = now_us();
    remember_sent_packet(session, seq);
    if (ack_bitmap != 0) {
        mark_ack_sent(session);
    }
    std::cout << "FLOW_CLOSE_NOTIFY conn=0x" << std::hex << session.connection_id << std::dec
              << " flow=" << flow_id
              << " reason=" << static_cast<unsigned int>(reason)
              << " detail=" << (detail ? detail : "unknown") << std::endl;
    return true;
}

// The optional second parity is expendable. Charge its outer bytes plus a
// conservative IPv6/UDP allowance. No sleeping or queuing for credit.
bool take_repeat_credit(SessionState& session, std::uint64_t bytes) {
    constexpr std::uint64_t scale = 1000000;
    const auto now = now_us();
    const auto elapsed = std::min<std::uint64_t>(scale, now - session.repeat_credit_us);
    session.repeat_credit_us = now;
    session.repeat_credit = std::min(kRepeatBurstBytes * scale,
        session.repeat_credit + elapsed * kRepeatBytesPerSec);
    if (bytes * scale > session.repeat_credit) {
        return false;
    }
    session.repeat_credit -= bytes * scale;
    return true;
}

bool send_fec_parity_packet(
    SOCKET tunnel_socket,
    const ServerOptions& options,
    SessionState& session,
    const sockaddr_storage& client_addr,
    int client_addr_len,
    std::uint8_t path_id,
    std::uint64_t ack_base,
    std::uint64_t ack_bitmap,
    std::uint32_t fec_group_id,
    std::uint8_t fec_k,
    std::uint8_t fec_n,
    const std::vector<rnetch::gpux::FecSourcePacket>& sources,
    Metrics& metrics,
    bool repeat = false) {
    const auto parity_payload = rnetch::gpux::encode_fec_parity_payload(sources);
    if (parity_payload.empty()) {
        ++metrics.drop_count;
        std::cerr << "DROP failed to encode FEC parity payload" << std::endl;
        return false;
    }
    if (repeat) {
        const auto size = parity_payload.size() + rnetch::gpux::kOuterHeaderSize + rnetch::gpux::kAuthTagSize;
        if (size > options.max_tunnel_packet_size || !take_repeat_credit(session, size + 48)) {
            ++metrics.fec_repeat_skipped;
            return false;
        }
    }

    const std::uint64_t packet_seq = session.next_packet_seq++;
    std::vector<unsigned char> outer;
    std::string error;
    if (!encode_session_packet(
            options,
            session,
            rnetch::gpux::PacketType::Parity,
            path_id,
            packet_seq,
            ack_base,
            ack_bitmap,
            parity_payload,
            outer,
            error,
            fec_group_id,
            fec_k,
            fec_n,
            fec_k)) {
        ++metrics.drop_count;
        std::cerr << "DROP failed to encode FEC parity: " << error << std::endl;
        return false;
    }

    const int sent = sendto(
        tunnel_socket,
        reinterpret_cast<const char*>(outer.data()),
        static_cast<int>(outer.size()),
        0,
        reinterpret_cast<const sockaddr*>(&client_addr),
        client_addr_len);
    if (sent == SOCKET_ERROR) {
        ++metrics.drop_count;
        return false;
    }

    session.last_tunnel_send_us = now_us();
    remember_sent_packet(session, packet_seq);
    if (ack_bitmap != 0) {
        mark_ack_sent(session);
    }
    ++metrics.fec_sent_count;
    if (session.adaptive) {
        session.adaptive->sent(packet_seq, session.last_tunnel_send_us,
            rnetch::gpux::FeedbackKind::Parity, metrics.adaptive);
    }
    if (repeat) {
        ++metrics.fec_repeat_count;
    }
    return true;
}

bool flush_session_fec_group(
    SOCKET tunnel_socket,
    const ServerOptions& options,
    SessionState& session,
    Metrics& metrics,
    bool force,
    const char* reason) {
    if (options.fec_downlink == 0 || session.fec_encode_sources.empty() || session.current_fec_group_id == 0) {
        return false;
    }
    if (!force) {
        if (options.fec_group_max_us == 0 || session.fec_encode_group_start_us == 0) {
            return false;
        }
        const std::uint64_t now = now_us();
        if (now < session.fec_encode_group_start_us + options.fec_group_max_us) {
            return false;
        }
    }

    const std::uint32_t fec_group_id = session.current_fec_group_id;
    const std::uint8_t fec_k = static_cast<std::uint8_t>(session.fec_encode_sources.size());
    const std::uint8_t fec_n = static_cast<std::uint8_t>(fec_k + 1);
    const std::uint8_t path_id = session.fec_encode_path_id;
    const std::uint64_t started_us = session.fec_encode_group_start_us;
    auto sources = std::move(session.fec_encode_sources);
    session.fec_encode_sources.clear();
    session.current_fec_group_id = 0;
    session.fec_encode_group_start_us = 0;

    std::uint64_t ack_base = 0;
    std::uint64_t ack_bitmap = 0;
    auto replay_it = session.replay_by_path.find(path_id);
    if (replay_it != session.replay_by_path.end()) {
        ack_snapshot(replay_it->second, ack_base, ack_bitmap);
    }
    if (options.verbose_data) {
        std::cout << "FEC_PARITY_DOWN group=" << fec_group_id
                  << " k=" << static_cast<unsigned int>(fec_k)
                  << " reason=" << (reason ? reason : "unknown") << std::endl;
    }
    const bool sent = send_fec_parity_packet(
        tunnel_socket,
        options,
        session,
        session.client_addr,
        session.client_addr_len,
        path_id,
        ack_base,
        ack_bitmap,
        fec_group_id,
        fec_k,
        fec_n,
        sources,
        metrics);
    if (options.fec_repeat_us != 0 && (session.fec_encode_repeat || !sent)) {
        const auto due = started_us + options.fec_repeat_us;
        // Original and first parity never wait for the optional repeat.
        // A delayed event loop must not create back-to-back recovery bursts.
        if (session.fec_repeats.size() >= kMaxPendingFecRepeats || sources.size() != 1 ||
            sources.front().payload.size() > 1472 || due < now_us() + 1000) {
            ++metrics.fec_repeat_skipped;
        } else {
            const auto expiry = started_us + std::min<std::uint64_t>(options.downlink_deadline_ms, 255) * 1000;
            session.fec_repeats.push_back({due, expiry, fec_group_id, path_id, std::move(sources)});
        }
    }
    return sent;
}

void flush_due_fec_groups(
    SOCKET tunnel_socket,
    const ServerOptions& options,
    SessionMap& sessions,
    Metrics& metrics) {
    if (options.fec_downlink == 0 || options.fec_group_max_us == 0) {
        return;
    }
    for (auto& kv : sessions) {
        auto& session = kv.second;
        flush_session_fec_group(tunnel_socket, options, session, metrics, false, "timer");
        while (!session.fec_repeats.empty()) {
            const auto now = now_us();
            const auto& item = session.fec_repeats.front();
            if (item.due_us > now) {
                break;
            }
            if (now < item.expires_us && now - item.due_us < 4000) {
                // A fresh outer sequence protects the same source. Existing
                // clients already retire the group on the first good copy.
                send_fec_parity_packet(tunnel_socket, options, session, session.client_addr,
                    session.client_addr_len, item.path_id, 0, 0, item.group_id, 1, 2,
                    item.sources, metrics, true);
            } else {
                ++metrics.fec_repeat_skipped;
            }
            session.fec_repeats.pop_front();
        }
    }
}

std::uint64_t next_fec_due_delay_us(
    const ServerOptions& options,
    const SessionMap& sessions,
    std::uint64_t default_timeout_us) {
    if (options.fec_downlink == 0 || options.fec_group_max_us == 0) {
        return default_timeout_us;
    }

    const std::uint64_t now = now_us();
    std::uint64_t best = default_timeout_us;
    for (const auto& kv : sessions) {
        const auto& session = kv.second;
        if (!session.fec_repeats.empty()) {
            const auto due = session.fec_repeats.front().due_us;
            if (due <= now) {
                return 0;
            }
            best = std::min(best, due - now);
        }
        if (session.fec_encode_sources.empty() || session.fec_encode_group_start_us == 0) {
            continue;
        }
        const std::uint64_t due = session.fec_encode_group_start_us + options.fec_group_max_us;
        if (due <= now) {
            return 0;
        }
        best = std::min(best, due - now);
    }
    return best;
}

bool wait_for_pacing(SessionState& session, const ServerOptions& options, std::uint64_t deadline_us, Metrics& metrics) {
    if (options.pacing_interval_us == 0 || session.last_tunnel_send_us == 0) {
        return true;
    }

    const std::uint64_t target_us = session.last_tunnel_send_us + options.pacing_interval_us;
    const std::uint64_t current_us = now_us();
    if (target_us <= current_us) {
        return true;
    }
    if (target_us > deadline_us) {
        ++metrics.stale_drop_count;
        ++metrics.drop_count;
        return false;
    }

    std::this_thread::sleep_for(std::chrono::microseconds(target_us - current_us));
    if (now_us() > deadline_us) {
        ++metrics.stale_drop_count;
        ++metrics.drop_count;
        return false;
    }
    return true;
}

void prune_fec_decode_groups(SessionState& session) {
    while (session.fec_decode_groups.size() > kMaxFecDecodeGroups) {
        session.fec_decode_groups.erase(session.fec_decode_groups.begin());
    }
}

bool replay_record_recovered(ReplayWindow& replay, std::uint64_t packet_seq, std::uint64_t replay_window) {
    const std::uint64_t window = std::max<std::uint64_t>(1, replay_window);

    if (!replay.initialized) {
        replay.initialized = true;
        replay.max_seq = packet_seq;
        replay.received.insert(packet_seq);
        return true;
    }

    if (packet_seq <= replay.max_seq) {
        if (replay.max_seq - packet_seq >= window || replay.received.find(packet_seq) != replay.received.end()) {
            return false;
        }
    } else {
        replay.max_seq = packet_seq;
    }

    replay.received.insert(packet_seq);
    while (!replay.received.empty() && replay.max_seq - *replay.received.begin() >= window) {
        replay.received.erase(replay.received.begin());
    }
    return true;
}

bool store_fec_source_and_try_recover(
    SessionState& session,
    const rnetch::gpux::OuterPacket& packet,
    rnetch::gpux::FecSourcePacket& recovered) {
    recovered = {};
    if (packet.fec_group_id == 0 || packet.fec_k == 0 || packet.fec_index >= packet.fec_k) {
        return false;
    }

    const std::uint64_t receive_time_us = now_us();
    auto& group = session.fec_decode_groups[packet.fec_group_id];
    group.group_id = packet.fec_group_id;
    group.fec_k = packet.fec_k;
    group.fec_n = packet.fec_n;
    if (group.first_seen_us == 0) {
        group.first_seen_us = receive_time_us;
    }
    auto existing = std::find_if(
        group.sources.begin(),
        group.sources.end(),
        [&](const rnetch::gpux::FecSourcePacket& source) {
            return source.fec_index == packet.fec_index;
        });
    if (existing == group.sources.end()) {
        rnetch::gpux::FecSourcePacket source;
        source.fec_index = packet.fec_index;
        source.packet_seq = packet.packet_seq;
        source.payload = packet.payload;
        source.received_time_us = receive_time_us;
        group.sources.push_back(std::move(source));
    }

    bool recovered_ok = false;
    if (group.has_parity) {
        recovered_ok = rnetch::gpux::recover_fec_payload(group.parity, group.sources, recovered, nullptr);
        if (recovered_ok) {
            recovered.received_time_us = group.first_seen_us;
            session.fec_decode_groups.erase(packet.fec_group_id);
        }
    }
    prune_fec_decode_groups(session);
    return recovered_ok;
}

bool store_fec_parity_and_try_recover(
    SessionState& session,
    const rnetch::gpux::OuterPacket& packet,
    rnetch::gpux::FecSourcePacket& recovered,
    std::string& error) {
    recovered = {};
    if (packet.fec_group_id == 0 || packet.fec_k == 0 || packet.fec_index < packet.fec_k) {
        return false;
    }

    const std::uint64_t receive_time_us = now_us();
    auto& group = session.fec_decode_groups[packet.fec_group_id];
    group.group_id = packet.fec_group_id;
    group.fec_k = packet.fec_k;
    group.fec_n = packet.fec_n;
    if (group.first_seen_us == 0) {
        group.first_seen_us = receive_time_us;
    }
    if (!rnetch::gpux::decode_fec_parity_payload(packet.payload, group.parity, &error)) {
        return false;
    }
    group.has_parity = true;

    const bool recovered_ok = rnetch::gpux::recover_fec_payload(group.parity, group.sources, recovered, nullptr);
    if (recovered_ok) {
        recovered.received_time_us = group.first_seen_us;
        session.fec_decode_groups.erase(packet.fec_group_id);
    }
    prune_fec_decode_groups(session);
    return recovered_ok;
}

void process_data_packet(
    const rnetch::gpux::OuterPacket& packet,
    const sockaddr_storage& client_addr,
    int client_addr_len,
    const ServerOptions& options,
    FlowMap& flows,
    Metrics& metrics,
    std::uint64_t recovery_elapsed_us,
    bool recovered) {
    std::string error;
    std::vector<rnetch::gpux::InnerDatagram> datagrams;
    if (!rnetch::gpux::decode_inner_datagrams(packet.payload, datagrams, &error)) {
        ++metrics.drop_count;
        std::cerr << "DROP invalid DATA: " << error << std::endl;
        return;
    }

    for (const auto& datagram : datagrams) {
        if (datagram.direction != 0) {
            ++metrics.drop_count;
            continue;
        }
        if (datagram.payload.size() > options.max_inner_payload_size) {
            ++metrics.drop_count;
            std::cerr << "DROP oversized inner payload len=" << datagram.payload.size() << std::endl;
            continue;
        }
        if (datagram.has_ttl_us && recovery_elapsed_us >= datagram.ttl_us) {
            ++metrics.stale_drop_count;
            ++metrics.drop_count;
            if (recovered) {
                ++metrics.fec_late_recovery_count;
            }
            if (options.verbose_data) {
                std::cerr << "DROP stale DATA flow=" << datagram.flow_id
                          << " ttl_us=" << datagram.ttl_us
                          << " elapsed_us=" << recovery_elapsed_us << std::endl;
            }
            continue;
        }

        FlowKey key{packet.connection_id, datagram.flow_id};
        auto flow_it = flows.find(key);
        if (flow_it == flows.end()) {
            ++metrics.drop_count;
            if (options.verbose_data) {
                std::cerr << "DROP DATA for unknown flow=" << datagram.flow_id << std::endl;
            }
            continue;
        }
        if (!same_endpoint(flow_it->second.client_addr, flow_it->second.client_addr_len, client_addr, client_addr_len)) {
            ++metrics.drop_count;
            std::cerr << "DROP DATA from unexpected client endpoint" << std::endl;
            continue;
        }

        const int sent = send(
            flow_it->second.egress_socket,
            reinterpret_cast<const char*>(datagram.payload.data()),
            static_cast<int>(datagram.payload.size()),
            0);
        if (sent == SOCKET_ERROR) {
            ++metrics.egress_error_count;
        } else {
            flow_it->second.last_activity_ms = now_ms();
            ++metrics.data_up_count;
            metrics.bytes_up += static_cast<std::uint64_t>(datagram.payload.size());
        }
        if (options.verbose_data) {
            std::cout << "DATA_UP flow=" << datagram.flow_id
                      << " bytes=" << datagram.payload.size()
                      << " sent=" << sent << std::endl;
        }
    }
}

bool process_recovered_data_packet(
    SOCKET tunnel_socket,
    const ServerOptions& options,
    SessionState& session,
    const rnetch::gpux::OuterPacket& basis_packet,
    const rnetch::gpux::FecSourcePacket& recovered,
    const sockaddr_storage& client_addr,
    int client_addr_len,
    FlowMap& flows,
    Metrics& metrics) {
    auto& replay = session.replay_by_path[basis_packet.path_id];
    if (!replay_record_recovered(replay, recovered.packet_seq, options.replay_window)) {
        return false;
    }

    rnetch::gpux::OuterPacket data_packet = basis_packet;
    data_packet.packet_type = rnetch::gpux::PacketType::Data;
    data_packet.packet_seq = recovered.packet_seq;
    data_packet.fec_index = recovered.fec_index;
    data_packet.payload = recovered.payload;
    const std::uint64_t received_time_us =
        recovered.received_time_us != 0 ? recovered.received_time_us : now_us();
    const std::uint64_t current_us = now_us();
    const std::uint64_t recovery_elapsed_us =
        current_us >= received_time_us ? current_us - received_time_us : 0;
    process_data_packet(
        data_packet,
        client_addr,
        client_addr_len,
        options,
        flows,
        metrics,
        recovery_elapsed_us,
        true);
    note_ack_pending(session);
    if (should_send_standalone_ack(session, false)) {
        send_ack_packet(tunnel_socket, options, session, basis_packet.path_id, metrics);
    }
    return true;
}

void handle_tunnel_packet(
    SOCKET tunnel_socket,
    const unsigned char* data,
    int len,
    const sockaddr_storage& client_addr,
    int client_addr_len,
    const ServerOptions& options,
    SessionMap& sessions,
    FlowMap& flows,
    SocketFlowMap& socket_to_flow,
    Metrics& metrics,
    bool& should_exit) {
    if (static_cast<std::size_t>(len) > options.max_tunnel_packet_size) {
        ++metrics.drop_count;
        std::cerr << "DROP oversized tunnel packet len=" << len << std::endl;
        return;
    }

    // Authenticate hellos before allocating state. An existing session is pinned
    // to its original endpoint, including rejected or retransmitted hellos.
    if (len >= 4 && std::memcmp(data, "GPUH", 4) == 0) {
        std::uint64_t id = 0;
        std::string error;
        std::vector<unsigned char> hello(data, data + len);
        if (!encrypted_profile(options.encryption) ||
            !rnetch::gpux::secure_hello_id(data, static_cast<std::size_t>(len), id) ||
            !rnetch::gpux::verify_client_hello(options.token, hello, &error)) {
            ++metrics.auth_drop_count;
            ++metrics.drop_count;
            return;
        }
        const auto now = now_ms();
        for (auto it = sessions.begin(); it != sessions.end();) {
            if (!it->second.authorized && now - it->second.handshake_started_ms > 5000) it = sessions.erase(it);
            else ++it;
        }
        auto existing = sessions.find(id);
        if (existing != sessions.end()) {
            auto& session = existing->second;
            if (!same_endpoint(session.client_addr, session.client_addr_len, client_addr, client_addr_len) ||
                session.client_hello != hello || !rate_allow(session, static_cast<std::uint64_t>(len), options, metrics)) {
                ++metrics.drop_count;
                return;
            }
            // Cached bytes only: retransmission must never rebuild a handshake.
            sendto(tunnel_socket, reinterpret_cast<const char*>(session.server_hello.data()),
                static_cast<int>(session.server_hello.size()), 0, reinterpret_cast<const sockaddr*>(&client_addr), client_addr_len);
            return;
        }
        if (sessions.size() >= 1024) {
            ++metrics.drop_count;
            return;
        }
        SessionState session;
        if (!rnetch::gpux::make_server_hello(options.token, hello, session.server_hello, session.aead_key, session.transcript, &error)) {
            ++metrics.auth_drop_count;
            ++metrics.drop_count;
            return;
        }
        session.connection_id = id;
        session.client_addr = client_addr;
        session.client_addr_len = client_addr_len;
        session.client_hello = std::move(hello);
        session.aead_key_ready = true;
        session.handshake_started_ms = now;
        auto inserted = sessions.emplace(id, std::move(session));
        const auto& reply = inserted.first->second.server_hello;
        sendto(tunnel_socket, reinterpret_cast<const char*>(reply.data()), static_cast<int>(reply.size()),
            0, reinterpret_cast<const sockaddr*>(&client_addr), client_addr_len);
        return;
    }

    rnetch::gpux::OuterPacket packet;
    std::string error;
    if (!rnetch::gpux::decode_outer_packet(data, static_cast<std::size_t>(len), packet, &error)) {
        ++metrics.drop_count;
        std::cerr << "DROP invalid GPUX packet: " << error << std::endl;
        return;
    }
    if (encrypted_profile(options.encryption)) {
        if (packet.version != rnetch::gpux::kSecureVersion || packet.flags != rnetch::gpux::kEncryptedPayloadFlag || packet.path_id != 0) {
            ++metrics.auth_drop_count;
            ++metrics.drop_count;
            std::cerr << "DROP plaintext packet while encrypted profile is required" << std::endl;
            return;
        }
        auto cached_session = sessions.find(packet.connection_id);
        if (cached_session == sessions.end() || !cached_session->second.aead_key_ready ||
            !same_endpoint(cached_session->second.client_addr, cached_session->second.client_addr_len, client_addr, client_addr_len) ||
            (!cached_session->second.authorized && now_ms() - cached_session->second.handshake_started_ms > 5000) ||
            !rnetch::gpux::decode_protected_outer_packet(data, static_cast<std::size_t>(len), cached_session->second.aead_key, packet, &error)) {
            ++metrics.auth_drop_count;
            ++metrics.drop_count;
            std::cerr << "DROP encrypted GPUX packet: " << error << std::endl;
            return;
        }
    }

    if (!encrypted_profile(options.encryption) && (packet.flags & rnetch::gpux::kPlaintextValidationFlag) == 0) {
        ++metrics.drop_count;
        std::cerr << "DROP unsupported encrypted/non-validation packet" << std::endl;
        return;
    }

    if (packet.packet_type == rnetch::gpux::PacketType::Chlo) {
        if (encrypted_profile(options.encryption)) {
            auto& session = sessions.at(packet.connection_id);
            const std::vector<unsigned char> expected(session.transcript.begin(), session.transcript.end());
            if (packet.packet_seq != 0 || packet.payload != expected || packet.ack_base != 0 || packet.ack_bitmap != 0 ||
                packet.fec_group_id != 0 || packet.fec_k != 0 || packet.fec_n != 0 || packet.fec_index != 0 ||
                !rate_allow(session, static_cast<std::uint64_t>(len), options, metrics)) {
                ++metrics.auth_drop_count;
                ++metrics.drop_count;
                return;
            }
            if (!session.authorized) {
                session.authorized = true;
                replay_accept(session.replay_by_path[0], 0, options.replay_window, metrics);
                ++metrics.chlo_count;
                std::cout << "CHLO conn=0x" << std::hex << packet.connection_id << std::dec << " secure_version=2" << std::endl;
            }
            // Duplicate Finished may mean the ACK was lost. Every response gets
            // a fresh sequence; the endpoint and key are never changed here.
            send_ack_packet(tunnel_socket, options, session, 0, metrics);
            return;
        }
        rnetch::gpux::Chlo chlo;
        if (!packet.payload.empty() || !options.token.empty()) {
            if (!rnetch::gpux::decode_chlo_payload(packet.payload, chlo, &error)) {
                ++metrics.auth_drop_count;
                ++metrics.drop_count;
                std::cerr << "DROP invalid CHLO: " << error << std::endl;
                return;
            }
            if (chlo.connection_id != packet.connection_id) {
                ++metrics.auth_drop_count;
                ++metrics.drop_count;
                std::cerr << "DROP CHLO connection_id mismatch" << std::endl;
                return;
            }
            if (!options.token.empty() && chlo.token != options.token) {
                ++metrics.auth_drop_count;
                ++metrics.drop_count;
                std::cerr << "DROP CHLO token mismatch conn=0x" << std::hex << packet.connection_id << std::dec << std::endl;
                return;
            }
        }

        auto existing = sessions.find(packet.connection_id);
        if (existing != sessions.end() && !same_endpoint(existing->second.client_addr, existing->second.client_addr_len, client_addr, client_addr_len)) {
            ++metrics.drop_count;
            return;
        }
        if (existing == sessions.end() && sessions.size() >= 1024) {
            ++metrics.drop_count;
            return;
        }
        auto& session = sessions[packet.connection_id];
        if (!session.authorized) {
            session.connection_id = packet.connection_id;
            session.next_packet_seq = 0;
        }
        if (!rate_allow(session, static_cast<std::uint64_t>(len), options, metrics)) {
            std::cerr << "DROP CHLO rate limit conn=0x" << std::hex << packet.connection_id << std::dec << std::endl;
            return;
        }
        if (!replay_accept(session.replay_by_path[packet.path_id], packet.packet_seq, options.replay_window, metrics)) {
            std::cerr << "DROP CHLO replay conn=0x" << std::hex << packet.connection_id << std::dec
                      << " seq=" << packet.packet_seq << std::endl;
            return;
        }
        session.client_addr = client_addr;
        session.client_addr_len = client_addr_len;
        session.authorized = true;
        note_ack_pending(session);
        observe_ack(session, packet, metrics);
        send_ack_packet(tunnel_socket, options, session, packet.path_id, metrics);
        ++metrics.chlo_count;
        std::cout << "CHLO conn=0x" << std::hex << packet.connection_id << std::dec
                  << " from=" << rnetch::gpux::sockaddr_to_string(reinterpret_cast<const sockaddr*>(&client_addr))
                  << std::endl;
        return;
    }

    SessionState* session = find_authorized_session(
        sessions,
        packet.connection_id,
        client_addr,
        client_addr_len,
        metrics);
    if (!session) {
        return;
    }
    if (!rate_allow(*session, static_cast<std::uint64_t>(len), options, metrics)) {
        std::cerr << "DROP rate limit conn=0x" << std::hex << packet.connection_id << std::dec << std::endl;
        return;
    }
    if (!replay_accept(session->replay_by_path[packet.path_id], packet.packet_seq, options.replay_window, metrics)) {
        std::cerr << "DROP replay conn=0x" << std::hex << packet.connection_id << std::dec
                  << " seq=" << packet.packet_seq << std::endl;
        return;
    }
    note_ack_pending(*session);
    observe_ack(*session, packet, metrics);

    if (packet.packet_type == rnetch::gpux::PacketType::Ack) {
        return;
    }

    const bool control_packet =
        packet.packet_type == rnetch::gpux::PacketType::FlowOpen ||
        packet.packet_type == rnetch::gpux::PacketType::FlowClose ||
        packet.packet_type == rnetch::gpux::PacketType::Close;
    if (control_packet || should_send_standalone_ack(*session, false)) {
        send_ack_packet(tunnel_socket, options, *session, packet.path_id, metrics);
    }

    if (packet.packet_type == rnetch::gpux::PacketType::FlowOpen) {
        rnetch::gpux::FlowOpen flow_open;
        if (!rnetch::gpux::decode_flow_open_payload(packet.payload, flow_open, &error)) {
            ++metrics.drop_count;
            std::cerr << "DROP invalid FLOW_OPEN: " << error << std::endl;
            return;
        }

        FlowKey key{packet.connection_id, flow_open.flow_id};
        if (options.reject_special_remotes &&
            is_special_remote_address(reinterpret_cast<const sockaddr*>(&flow_open.remote_addr))) {
            ++metrics.rejected_flow_count;
            ++metrics.drop_count;
            send_flow_close_packet(
                tunnel_socket,
                options,
                *session,
                packet.path_id,
                flow_open.flow_id,
                kFlowCloseRejectedRemote,
                metrics,
                "rejected-remote");
            std::cerr << "DROP FLOW_OPEN disallowed remote="
                      << rnetch::gpux::sockaddr_to_string(reinterpret_cast<const sockaddr*>(&flow_open.remote_addr))
                      << std::endl;
            return;
        }

        close_flow(key, flows, socket_to_flow, metrics, "replace");

        if (flows.size() >= options.max_flows ||
            count_connection_flows(flows, packet.connection_id) >= options.max_flows_per_client) {
            ++metrics.rejected_flow_count;
            ++metrics.drop_count;
            send_flow_close_packet(
                tunnel_socket,
                options,
                *session,
                packet.path_id,
                flow_open.flow_id,
                kFlowCloseFlowLimit,
                metrics,
                "flow-limit");
            std::cerr << "DROP FLOW_OPEN flow limit reached: global=" << flows.size()
                      << "/" << options.max_flows
                      << " client=" << count_connection_flows(flows, packet.connection_id)
                      << "/" << options.max_flows_per_client << std::endl;
            return;
        }

        SOCKET egress_socket = create_connected_udp_socket(reinterpret_cast<const sockaddr*>(&flow_open.remote_addr));
        if (egress_socket == INVALID_SOCKET) {
            ++metrics.egress_error_count;
            send_flow_close_packet(
                tunnel_socket,
                options,
                *session,
                packet.path_id,
                flow_open.flow_id,
                kFlowCloseEgressFailed,
                metrics,
                "egress-failed");
            std::cerr << "FLOW_OPEN failed to create egress socket for "
                      << rnetch::gpux::sockaddr_to_string(reinterpret_cast<const sockaddr*>(&flow_open.remote_addr))
                      << std::endl;
            return;
        }
        if (!register_epoll_socket(egress_socket)) {
            ++metrics.egress_error_count;
            send_flow_close_packet(
                tunnel_socket,
                options,
                *session,
                packet.path_id,
                flow_open.flow_id,
                kFlowCloseEgressFailed,
                metrics,
                "epoll-register-failed");
            closesocket(egress_socket);
            return;
        }

        FlowState state;
        state.key = key;
        state.egress_socket = egress_socket;
        state.client_addr = client_addr;
        state.client_addr_len = client_addr_len;
        state.path_id = packet.path_id;
        state.last_activity_ms = now_ms();
        state.remote_text = rnetch::gpux::sockaddr_to_string(reinterpret_cast<const sockaddr*>(&flow_open.remote_addr));

        socket_to_flow[egress_socket] = key;
        flows[key] = state;
        ++metrics.flow_open_count;
        std::cout << "FLOW_OPEN conn=0x" << std::hex << packet.connection_id << std::dec
                  << " flow=" << flow_open.flow_id
                  << " remote=" << state.remote_text
                  << " profile=" << flow_open.profile << std::endl;
        return;
    }

    if (packet.packet_type == rnetch::gpux::PacketType::Data) {
        rnetch::gpux::FecSourcePacket recovered;
        const bool recovered_from_source = store_fec_source_and_try_recover(*session, packet, recovered);
        process_data_packet(packet, client_addr, client_addr_len, options, flows, metrics, 0, false);
        if (recovered_from_source &&
            process_recovered_data_packet(
                tunnel_socket,
                options,
                *session,
                packet,
                recovered,
                client_addr,
                client_addr_len,
                flows,
                metrics)) {
            ++metrics.fec_recovery_count;
        }
        return;
    }

    if (packet.packet_type == rnetch::gpux::PacketType::Parity) {
        rnetch::gpux::FecSourcePacket recovered;
        error.clear();
        if (store_fec_parity_and_try_recover(*session, packet, recovered, error)) {
            if (process_recovered_data_packet(
                    tunnel_socket,
                    options,
                    *session,
                    packet,
                    recovered,
                    client_addr,
                    client_addr_len,
                    flows,
                    metrics)) {
                ++metrics.fec_recovery_count;
            }
        } else if (!error.empty()) {
            ++metrics.drop_count;
            std::cerr << "DROP invalid FEC parity: " << error << std::endl;
        }
        return;
    }

    if (packet.packet_type == rnetch::gpux::PacketType::FlowClose) {
        std::uint32_t flow_id = 0;
        std::uint8_t reason = 0;
        if (rnetch::gpux::decode_flow_close_payload(packet.payload, flow_id, reason)) {
            close_flow(FlowKey{packet.connection_id, flow_id}, flows, socket_to_flow, metrics, "client-close");
        } else {
            ++metrics.drop_count;
        }
        return;
    }

    if (packet.packet_type == rnetch::gpux::PacketType::Close) {
        std::cout << "CLOSE conn=0x" << std::hex << packet.connection_id << std::dec << std::endl;
        close_connection(packet.connection_id, flows, socket_to_flow, metrics);
        sessions.erase(packet.connection_id);
        should_exit = true;
        return;
    }

    ++metrics.drop_count;
    std::cerr << "DROP unsupported packet type" << std::endl;
}

bool prepare_egress_datagram_no_fec(
    SOCKET egress_socket,
    const unsigned char* buffer,
    int received,
    const ServerOptions& options,
    SessionMap& sessions,
    FlowMap& flows,
    SocketFlowMap& socket_to_flow,
    Metrics& metrics,
    PendingDownlinkSend& pending) {
    auto key_it = socket_to_flow.find(egress_socket);
    if (key_it == socket_to_flow.end()) {
        return false;
    }

    auto flow_it = flows.find(key_it->second);
    if (flow_it == flows.end()) {
        return false;
    }

    auto session_it = sessions.find(flow_it->second.key.connection_id);
    if (session_it == sessions.end() || !session_it->second.authorized) {
        ++metrics.drop_count;
        std::cerr << "DROP egress packet for missing session conn=0x" << std::hex
                  << flow_it->second.key.connection_id << std::dec << std::endl;
        return false;
    }
    SessionState& session = session_it->second;

    const std::uint64_t birth_us = now_us();
    const std::uint64_t deadline_us =
        birth_us + static_cast<std::uint64_t>(std::max<std::uint64_t>(1, options.downlink_deadline_ms)) * 1000ull;
    const std::uint64_t encode_time_us = now_us();
    if (encode_time_us >= deadline_us) {
        ++metrics.stale_drop_count;
        ++metrics.drop_count;
        std::cerr << "DROP stale DATA_DOWN flow=" << flow_it->second.key.flow_id << std::endl;
        return true;
    }
    const std::uint32_t ttl_us = clamp_ttl_us(deadline_us - encode_time_us);
    auto inner = rnetch::gpux::encode_inner_datagram(
        flow_it->second.key.flow_id,
        1,
        static_cast<std::uint8_t>(std::min<std::uint64_t>(options.downlink_deadline_ms, 255)),
        buffer,
        static_cast<std::size_t>(received),
        ttl_us);

    std::uint64_t ack_base = 0;
    std::uint64_t ack_bitmap = 0;
    auto replay_it = session.replay_by_path.find(flow_it->second.path_id);
    if (replay_it != session.replay_by_path.end()) {
        ack_snapshot(replay_it->second, ack_base, ack_bitmap);
    }
    const std::uint64_t packet_seq = session.next_packet_seq++;
    std::vector<unsigned char> outer;
    std::string error;
    if (!encode_session_packet(
            options,
            session,
            rnetch::gpux::PacketType::Data,
            flow_it->second.path_id,
            packet_seq,
            ack_base,
            ack_bitmap,
            inner,
            outer,
            error)) {
        ++metrics.drop_count;
        std::cerr << "DROP failed to encode DATA_DOWN: " << error << std::endl;
        return true;
    }

    pending.flow_key = flow_it->second.key;
    pending.flow_id = flow_it->second.key.flow_id;
    pending.client_addr = flow_it->second.client_addr;
    pending.client_addr_len = flow_it->second.client_addr_len;
    pending.outer = std::move(outer);
    pending.packet_seq = packet_seq;
    pending.payload_size = static_cast<std::uint64_t>(received);
    pending.deadline_us = deadline_us;
    pending.has_ack = ack_bitmap != 0;
    return true;
}

bool process_egress_datagram(
    SOCKET tunnel_socket,
    SOCKET egress_socket,
    const unsigned char* buffer,
    int received,
    const ServerOptions& options,
    SessionMap& sessions,
    FlowMap& flows,
    SocketFlowMap& socket_to_flow,
    Metrics& metrics) {
    auto key_it = socket_to_flow.find(egress_socket);
    if (key_it == socket_to_flow.end()) {
        return false;
    }

    auto flow_it = flows.find(key_it->second);
    if (flow_it == flows.end()) {
        return false;
    }

    auto session_it = sessions.find(flow_it->second.key.connection_id);
    if (session_it == sessions.end() || !session_it->second.authorized) {
        ++metrics.drop_count;
        std::cerr << "DROP egress packet for missing session conn=0x" << std::hex
                  << flow_it->second.key.connection_id << std::dec << std::endl;
        return false;
    }
    SessionState& session = session_it->second;

    const std::uint64_t birth_us = now_us();
    const std::uint64_t deadline_us =
        birth_us + static_cast<std::uint64_t>(std::max<std::uint64_t>(1, options.downlink_deadline_ms)) * 1000ull;
    if (!wait_for_pacing(session, options, deadline_us, metrics)) {
        std::cerr << "DROP stale DATA_DOWN flow=" << flow_it->second.key.flow_id << std::endl;
        return true;
    }

    const std::uint64_t encode_time_us = now_us();
    if (encode_time_us >= deadline_us) {
        ++metrics.stale_drop_count;
        ++metrics.drop_count;
        std::cerr << "DROP stale DATA_DOWN flow=" << flow_it->second.key.flow_id << std::endl;
        return true;
    }
    const std::uint32_t ttl_us = clamp_ttl_us(deadline_us - encode_time_us);
    auto inner = rnetch::gpux::encode_inner_datagram(
        flow_it->second.key.flow_id,
        1,
        static_cast<std::uint8_t>(std::min<std::uint64_t>(options.downlink_deadline_ms, 255)),
        buffer,
        static_cast<std::size_t>(received),
        ttl_us);

    std::uint32_t fec_group_id = 0;
    std::uint8_t fec_k = 0;
    std::uint8_t fec_n = 0;
    std::uint8_t fec_index = 0;
    rnetch::gpux::Protection protection{3, false, false};
    if (options.fec_adaptive) {
        if (!session.adaptive) {
            session.adaptive.emplace(options.fec_burst_predict);
        }
        protection = session.adaptive->choose(encode_time_us);
        // A competitive-game profile can require at least one parity even
        // when feedback is clean. Record the selected level in the ACK model.
        protection.copies = std::max(protection.copies, static_cast<unsigned>(options.fec_min_copies));
    }
    if (options.fec_downlink >= 1 && options.fec_downlink_k == 1 &&
        !session.fec_encode_sources.empty()) {
        // Drain the preceding source with its own policy, even when the
        // current source no longer needs parity.
        flush_session_fec_group(tunnel_socket, options, session, metrics, true, "next-data");
    }
    if (options.fec_downlink >= 1 && protection.copies > 1) {
        // In 1+1 mode DATA is complete immediately.  Stagger the parity until
        // the timer or the next datagram, whichever is first.  Keep at most
        // one pending source, even when several datagrams share a receive batch.
        if (!session.fec_encode_sources.empty() &&
            session.fec_encode_path_id != flow_it->second.path_id) {
            flush_session_fec_group(tunnel_socket, options, session, metrics, true, "path-change");
        }
        if (session.fec_encode_sources.empty()) {
            session.current_fec_group_id = session.next_fec_group_id++;
            if (session.current_fec_group_id == 0) {
                session.current_fec_group_id = session.next_fec_group_id++;
            }
            session.fec_encode_group_start_us = now_us();
            session.fec_encode_path_id = flow_it->second.path_id;
            session.fec_encode_repeat = protection.copies == 3;
        }
        fec_group_id = session.current_fec_group_id;
        fec_k = static_cast<std::uint8_t>(options.fec_downlink_k);
        fec_n = static_cast<std::uint8_t>(options.fec_downlink_k + 1);
        fec_index = static_cast<std::uint8_t>(session.fec_encode_sources.size());
    }

    std::uint64_t ack_base = 0;
    std::uint64_t ack_bitmap = 0;
    auto replay_it = session.replay_by_path.find(flow_it->second.path_id);
    if (replay_it != session.replay_by_path.end()) {
        ack_snapshot(replay_it->second, ack_base, ack_bitmap);
    }
    const std::uint64_t packet_seq = session.next_packet_seq++;
    std::vector<unsigned char> outer;
    std::string error;
    if (!encode_session_packet(
            options,
            session,
            rnetch::gpux::PacketType::Data,
            flow_it->second.path_id,
            packet_seq,
            ack_base,
            ack_bitmap,
            inner,
            outer,
            error,
            fec_group_id,
            fec_k,
            fec_n,
            fec_index)) {
        ++metrics.drop_count;
        std::cerr << "DROP failed to encode DATA_DOWN: " << error << std::endl;
        return true;
    }

    const int sent = sendto(
        tunnel_socket,
        reinterpret_cast<const char*>(outer.data()),
        static_cast<int>(outer.size()),
        0,
        reinterpret_cast<const sockaddr*>(&flow_it->second.client_addr),
        flow_it->second.client_addr_len);

    if (sent == SOCKET_ERROR) {
        ++metrics.drop_count;
    } else {
        session.last_tunnel_send_us = now_us();
        remember_sent_packet(session, packet_seq);
        if (ack_bitmap != 0) {
            mark_ack_sent(session);
        }
        flow_it->second.last_activity_ms = now_ms();
        ++metrics.data_down_count;
        metrics.bytes_down += static_cast<std::uint64_t>(received);
        if (session.adaptive) {
            auto& m = metrics.adaptive;
            m.single += protection.copies == 1;
            m.dual += protection.copies == 2;
            m.triple += protection.copies == 3;
            m.predicted += protection.predicted;
            m.feedback_guard += protection.feedback_guard;
            m.budget_guard += protection.budget_guard;
            m.jitter_guard += protection.jitter_guard;
            session.adaptive->sent(packet_seq, session.last_tunnel_send_us,
                rnetch::gpux::data_kind(protection.copies), m);
        }

        if (options.fec_downlink >= 1 && fec_group_id != 0) {
            rnetch::gpux::FecSourcePacket source;
            source.fec_index = fec_index;
            source.packet_seq = packet_seq;
            source.payload = inner;
            session.fec_encode_sources.push_back(std::move(source));
            if (session.fec_encode_sources.size() >= fec_k &&
                (fec_k != 1 || options.fec_group_max_us == 0)) {
                flush_session_fec_group(tunnel_socket, options, session, metrics, true, "full");
            }
        }
    }

    if (options.verbose_data) {
        std::cout << "DATA_DOWN flow=" << flow_it->second.key.flow_id
                  << " bytes=" << received
                  << " tunnel_sent=" << sent << std::endl;
    }
    return true;
}

bool handle_egress_packet(
    SOCKET tunnel_socket,
    SOCKET egress_socket,
    const ServerOptions& options,
    SessionMap& sessions,
    FlowMap& flows,
    SocketFlowMap& socket_to_flow,
    Metrics& metrics) {
    unsigned char buffer[65535];
    const int received = recv(egress_socket, reinterpret_cast<char*>(buffer), sizeof(buffer), 0);
    if (received <= 0) {
#ifndef _WIN32
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return false;
        }
#endif
        ++metrics.egress_error_count;
        return false;
    }
    return process_egress_datagram(
        tunnel_socket,
        egress_socket,
        buffer,
        received,
        options,
        sessions,
        flows,
        socket_to_flow,
        metrics);
}

#ifndef _WIN32
void flush_downlink_send_batch(
    SOCKET tunnel_socket,
    const ServerOptions& options,
    SessionMap& sessions,
    FlowMap& flows,
    Metrics& metrics,
    std::vector<PendingDownlinkSend>& pending_sends) {
    if (pending_sends.empty()) {
        return;
    }

    std::array<iovec, kSendmmsgBatch> iovecs{};
    std::array<mmsghdr, kSendmmsgBatch> messages{};
    std::array<std::size_t, kSendmmsgBatch> pending_indices{};
    unsigned int sendable_count = 0;
    const std::uint64_t current_us = now_us();
    for (std::size_t i = 0; i < pending_sends.size(); ++i) {
        auto& pending = pending_sends[i];
        if (pending.deadline_us <= current_us) {
            ++metrics.stale_drop_count;
            ++metrics.drop_count;
            if (options.verbose_data) {
                std::cerr << "DROP stale DATA_DOWN flow=" << pending.flow_id << std::endl;
            }
            continue;
        }
        if (sendable_count >= kSendmmsgBatch) {
            ++metrics.drop_count;
            continue;
        }

        iovecs[sendable_count].iov_base = pending.outer.data();
        iovecs[sendable_count].iov_len = pending.outer.size();
        messages[sendable_count].msg_hdr.msg_iov = &iovecs[sendable_count];
        messages[sendable_count].msg_hdr.msg_iovlen = 1;
        messages[sendable_count].msg_hdr.msg_name = &pending.client_addr;
        messages[sendable_count].msg_hdr.msg_namelen = static_cast<socklen_t>(pending.client_addr_len);
        pending_indices[sendable_count] = i;
        ++sendable_count;
    }

    if (sendable_count == 0) {
        pending_sends.clear();
        return;
    }

    const int sent_count = sendmmsg(tunnel_socket, messages.data(), sendable_count, 0);
    if (sent_count < 0) {
        metrics.drop_count += sendable_count;
        if (options.verbose_data) {
            std::cerr << "sendmmsg DATA_DOWN failed: " << errno << std::endl;
        }
        pending_sends.clear();
        return;
    }

    const std::uint64_t send_time_us = now_us();
    const std::uint64_t activity_ms = now_ms();
    for (int i = 0; i < sent_count; ++i) {
        auto& pending = pending_sends[pending_indices[static_cast<std::size_t>(i)]];
        auto session_it = sessions.find(pending.flow_key.connection_id);
        if (session_it != sessions.end()) {
            session_it->second.last_tunnel_send_us = send_time_us;
            remember_sent_packet(session_it->second, pending.packet_seq);
            if (pending.has_ack) {
                mark_ack_sent(session_it->second);
            }
        }
        auto flow_it = flows.find(pending.flow_key);
        if (flow_it != flows.end()) {
            flow_it->second.last_activity_ms = activity_ms;
        }
        ++metrics.data_down_count;
        metrics.bytes_down += pending.payload_size;
        if (options.verbose_data) {
            std::cout << "DATA_DOWN flow=" << pending.flow_id
                      << " bytes=" << pending.payload_size
                      << " tunnel_sent=" << messages[static_cast<std::size_t>(i)].msg_len
                      << std::endl;
        }
    }

    if (sent_count < static_cast<int>(sendable_count)) {
        metrics.drop_count += static_cast<std::uint64_t>(sendable_count - static_cast<unsigned int>(sent_count));
        if (options.verbose_data) {
            for (unsigned int i = static_cast<unsigned int>(sent_count); i < sendable_count; ++i) {
                const auto& pending = pending_sends[pending_indices[i]];
                std::cerr << "DROP failed DATA_DOWN flow=" << pending.flow_id << std::endl;
            }
        }
    }

    pending_sends.clear();
}

void drain_tunnel_socket(
    SOCKET tunnel_socket,
    const ServerOptions& options,
    SessionMap& sessions,
    FlowMap& flows,
    SocketFlowMap& socket_to_flow,
    Metrics& metrics,
    bool& should_exit) {
    while (!should_exit) {
        std::array<std::array<unsigned char, 65535>, kRecvmmsgBatch> buffers{};
        std::array<sockaddr_storage, kRecvmmsgBatch> client_addrs{};
        std::array<iovec, kRecvmmsgBatch> iovecs{};
        std::array<mmsghdr, kRecvmmsgBatch> messages{};
        for (unsigned int i = 0; i < kRecvmmsgBatch; ++i) {
            iovecs[i].iov_base = buffers[i].data();
            iovecs[i].iov_len = buffers[i].size();
            messages[i].msg_hdr.msg_iov = &iovecs[i];
            messages[i].msg_hdr.msg_iovlen = 1;
            messages[i].msg_hdr.msg_name = &client_addrs[i];
            messages[i].msg_hdr.msg_namelen = sizeof(client_addrs[i]);
        }

        const int received_count = recvmmsg(tunnel_socket, messages.data(), kRecvmmsgBatch, 0, nullptr);
        if (received_count < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
            ++metrics.drop_count;
            std::cerr << "recvmmsg tunnel failed: " << errno << std::endl;
            return;
        }
        if (received_count == 0) {
            return;
        }

        for (int i = 0; i < received_count && !should_exit; ++i) {
            const int received = static_cast<int>(messages[i].msg_len);
            if (received <= 0) {
                continue;
            }
            bool packet_requested_exit = false;
            handle_tunnel_packet(
                tunnel_socket,
                buffers[static_cast<std::size_t>(i)].data(),
                received,
                client_addrs[static_cast<std::size_t>(i)],
                static_cast<int>(messages[static_cast<std::size_t>(i)].msg_hdr.msg_namelen),
                options,
                sessions,
                flows,
                socket_to_flow,
                metrics,
                packet_requested_exit);
            if (packet_requested_exit && options.exit_after_close) {
                should_exit = true;
            }
        }

        if (received_count < static_cast<int>(kRecvmmsgBatch)) {
            return;
        }
    }
}

void drain_egress_socket(
    SOCKET tunnel_socket,
    SOCKET egress_socket,
    const ServerOptions& options,
    SessionMap& sessions,
    FlowMap& flows,
    SocketFlowMap& socket_to_flow,
    Metrics& metrics) {
    while (socket_to_flow.find(egress_socket) != socket_to_flow.end()) {
        std::array<std::array<unsigned char, 65535>, kRecvmmsgBatch> buffers{};
        std::array<iovec, kRecvmmsgBatch> iovecs{};
        std::array<mmsghdr, kRecvmmsgBatch> messages{};
        for (unsigned int i = 0; i < kRecvmmsgBatch; ++i) {
            iovecs[i].iov_base = buffers[i].data();
            iovecs[i].iov_len = buffers[i].size();
            messages[i].msg_hdr.msg_iov = &iovecs[i];
            messages[i].msg_hdr.msg_iovlen = 1;
        }

        const int received_count = recvmmsg(egress_socket, messages.data(), kRecvmmsgBatch, 0, nullptr);
        if (received_count < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EBADF) {
                return;
            }
            ++metrics.egress_error_count;
            std::cerr << "recvmmsg egress failed: " << errno << std::endl;
            return;
        }
        if (received_count == 0) {
            return;
        }

        const bool can_batch_send = options.pacing_interval_us == 0 && options.fec_downlink == 0;
        std::vector<PendingDownlinkSend> pending_sends;
        if (can_batch_send) {
            pending_sends.reserve(static_cast<std::size_t>(received_count));
        }

        for (int i = 0; i < received_count; ++i) {
            const int received = static_cast<int>(messages[i].msg_len);
            if (received <= 0) {
                continue;
            }
            if (can_batch_send) {
                PendingDownlinkSend pending;
                if (prepare_egress_datagram_no_fec(
                        egress_socket,
                        buffers[static_cast<std::size_t>(i)].data(),
                        received,
                        options,
                        sessions,
                        flows,
                        socket_to_flow,
                        metrics,
                        pending) &&
                    !pending.outer.empty()) {
                    pending_sends.push_back(std::move(pending));
                }
            } else {
                process_egress_datagram(
                    tunnel_socket,
                    egress_socket,
                    buffers[static_cast<std::size_t>(i)].data(),
                    received,
                    options,
                    sessions,
                    flows,
                    socket_to_flow,
                    metrics);
            }
        }
        if (can_batch_send) {
            flush_downlink_send_batch(tunnel_socket, options, sessions, flows, metrics, pending_sends);
        }

        if (received_count < static_cast<int>(kRecvmmsgBatch)) {
            return;
        }
    }
}

int epoll_timeout_ms(std::uint64_t timeout_us) {
    const std::uint64_t timeout_ms = (timeout_us + 999) / 1000;
    return static_cast<int>(std::min<std::uint64_t>(timeout_ms, static_cast<std::uint64_t>(std::numeric_limits<int>::max())));
}
#endif

} // namespace

int main(int argc, char** argv) {
    ServerOptions options;
    if (!parse_args(argc, argv, options)) {
        return 1;
    }

#ifdef _WIN32
    WSADATA wsaData;
    const int wsa_result = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (wsa_result != 0) {
        std::cerr << "WSAStartup failed: " << wsa_result << std::endl;
        return 1;
    }
#endif

    SOCKET tunnel_socket = create_bound_udp_socket(options.listen_host, options.listen_port);
    if (tunnel_socket == INVALID_SOCKET) {
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    FlowMap flows;
    SocketFlowMap socket_to_flow;
    SessionMap sessions;
    Metrics metrics;
    std::uint64_t last_metrics_ms = now_ms();

    std::cout << "GPUX server listening on udp://" << options.listen_host << ":" << options.listen_port
              << " max_flows=" << options.max_flows
              << " flow_idle_timeout_ms=" << options.flow_idle_timeout_ms
              << " max_tunnel_packet_size=" << options.max_tunnel_packet_size
              << " downlink_deadline_ms=" << options.downlink_deadline_ms
              << " pacing_interval_us=" << options.pacing_interval_us
              << " metrics_interval_ms=" << options.metrics_interval_ms
              << " verbose_data=" << (options.verbose_data ? 1 : 0)
              << " reject_special_remotes=" << (options.reject_special_remotes ? 1 : 0)
              << " fec_level=" << options.fec_level
              << " fec_downlink=" << options.fec_downlink
              << " fec_downlink_k=" << options.fec_downlink_k
              << " fec_group_max_us=" << options.fec_group_max_us
              << " fec_repeat_us=" << options.fec_repeat_us
              << " fec_adaptive=" << options.fec_adaptive
              << " fec_burst_predict=" << (options.fec_adaptive && options.fec_burst_predict)
              << " fec_min_copies=" << options.fec_min_copies
              << std::endl;

    bool should_exit = false;
#ifndef _WIN32
    std::set<SOCKET> epoll_egress_sockets;
    const int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) {
        std::cerr << "epoll_create1 failed: " << errno << std::endl;
        closesocket(tunnel_socket);
        return 1;
    }
    set_epoll_registration_context(epoll_fd, &epoll_egress_sockets);
    if (!set_socket_nonblocking(tunnel_socket)) {
        std::cerr << "failed to set nonblocking tunnel socket: " << errno << std::endl;
        close(epoll_fd);
        closesocket(tunnel_socket);
        return 1;
    }
    epoll_event tunnel_event{};
    tunnel_event.events = EPOLLIN | EPOLLERR | EPOLLHUP;
    tunnel_event.data.fd = tunnel_socket;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, tunnel_socket, &tunnel_event) != 0) {
        std::cerr << "epoll_ctl ADD tunnel failed: " << errno << std::endl;
        close(epoll_fd);
        closesocket(tunnel_socket);
        return 1;
    }

    while (!should_exit) {
        constexpr std::uint64_t kDefaultSelectTimeoutUs = 200000;
        const std::uint64_t select_timeout_us = next_fec_due_delay_us(options, sessions, kDefaultSelectTimeoutUs);
        epoll_event events[kEpollMaxEvents]{};
        const int ready = epoll_wait(epoll_fd, events, kEpollMaxEvents, epoll_timeout_ms(select_timeout_us));
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            std::cerr << "epoll_wait failed: " << errno << std::endl;
            break;
        }

        for (int i = 0; i < ready && !should_exit; ++i) {
            const SOCKET ready_socket = events[i].data.fd;
            if (ready_socket == tunnel_socket) {
                drain_tunnel_socket(
                    tunnel_socket,
                    options,
                    sessions,
                    flows,
                    socket_to_flow,
                    metrics,
                    should_exit);
            } else if ((events[i].events & (EPOLLIN | EPOLLERR | EPOLLHUP)) != 0) {
                drain_egress_socket(tunnel_socket, ready_socket, options, sessions, flows, socket_to_flow, metrics);
            }
        }

        flush_due_fec_groups(tunnel_socket, options, sessions, metrics);
        sweep_idle_flows(options, flows, socket_to_flow, metrics);
        const std::uint64_t now = now_ms();
        if (options.metrics_interval_ms > 0 && now - last_metrics_ms >= options.metrics_interval_ms) {
            print_metrics(metrics, flows.size());
            last_metrics_ms = now;
        }
    }
    set_epoll_registration_context(-1, nullptr);
    close(epoll_fd);
#else
    // Winsock select can round a 3ms timeout up to a 15.6ms system tick.
    // Use a process-local timer only while a K=1 parity packet is pending.
    HANDLE fec_timer = nullptr;
    if (options.fec_downlink && options.fec_downlink_k == 1) {
        constexpr DWORD high_resolution = 0x00000002; // CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
        fec_timer = CreateWaitableTimerExW(nullptr, nullptr, high_resolution, TIMER_MODIFY_STATE | SYNCHRONIZE);
    }
    while (!should_exit) {
        fd_set read_set;
        FD_ZERO(&read_set);
        FD_SET(tunnel_socket, &read_set);

        for (const auto& kv : socket_to_flow) {
            FD_SET(kv.first, &read_set);
        }

        constexpr std::uint64_t kDefaultSelectTimeoutUs = 200000;
        const std::uint64_t select_timeout_us = next_fec_due_delay_us(options, sessions, kDefaultSelectTimeoutUs);
        timeval timeout{};
        timeout.tv_sec = 0;
        const bool short_wait = fec_timer && select_timeout_us < kDefaultSelectTimeoutUs;
        timeout.tv_usec = short_wait ? 0 : static_cast<long>(select_timeout_us);

        const int ready = select(select_nfds(tunnel_socket, socket_to_flow), &read_set, nullptr, nullptr, &timeout);
        if (ready == SOCKET_ERROR) {
            std::cerr << "select failed: " << WSAGetLastError() << std::endl;
            break;
        }
        if (ready == 0 && short_wait && select_timeout_us > 0) {
            LARGE_INTEGER delay{};
            delay.QuadPart = -10 * static_cast<LONGLONG>(std::min<std::uint64_t>(select_timeout_us, 1000));
            if (!SetWaitableTimer(fec_timer, &delay, 0, nullptr, nullptr, FALSE) ||
                WaitForSingleObject(fec_timer, 20) != WAIT_OBJECT_0) {
                CloseHandle(fec_timer);
                fec_timer = nullptr;
            }
        }

        if (ready > 0 && FD_ISSET(tunnel_socket, &read_set)) {
            unsigned char buffer[65535];
            sockaddr_storage client_addr{};
            SockLen client_addr_len = sizeof(client_addr);
            const int received = recvfrom(
                tunnel_socket,
                reinterpret_cast<char*>(buffer),
                sizeof(buffer),
                0,
                reinterpret_cast<sockaddr*>(&client_addr),
                &client_addr_len);
            if (received > 0) {
                bool packet_requested_exit = false;
                handle_tunnel_packet(
                    tunnel_socket,
                    buffer,
                    received,
                    client_addr,
                    static_cast<int>(client_addr_len),
                    options,
                    sessions,
                    flows,
                    socket_to_flow,
                    metrics,
                    packet_requested_exit);
                if (packet_requested_exit && options.exit_after_close) {
                    should_exit = true;
                }
            }
        }

        if (ready > 0) {
            std::vector<SOCKET> readable_egress;
            for (const auto& kv : socket_to_flow) {
                if (FD_ISSET(kv.first, &read_set)) {
                    readable_egress.push_back(kv.first);
                }
            }
            for (const auto s : readable_egress) {
                handle_egress_packet(tunnel_socket, s, options, sessions, flows, socket_to_flow, metrics);
            }
        }

        flush_due_fec_groups(tunnel_socket, options, sessions, metrics);
        sweep_idle_flows(options, flows, socket_to_flow, metrics);
        const std::uint64_t now = now_ms();
        if (options.metrics_interval_ms > 0 && now - last_metrics_ms >= options.metrics_interval_ms) {
            print_metrics(metrics, flows.size());
            last_metrics_ms = now;
        }
    }
    if (fec_timer) {
        CloseHandle(fec_timer);
    }
#endif

    for (auto& kv : flows) {
        if (kv.second.egress_socket != INVALID_SOCKET) {
            closesocket(kv.second.egress_socket);
        }
    }
    flows.clear();
    socket_to_flow.clear();
    sessions.clear();
    print_metrics(metrics, 0);
    closesocket(tunnel_socket);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
