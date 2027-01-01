#include "gpux_protocol.h"
#include "gpux_handshake.h"
#include "gpux_adaptive.h"

#include <cassert>
#include <algorithm>
#include <cstring>
#include <iostream>

namespace {

sockaddr_in make_v4(const char* ip, unsigned short port) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &addr.sin_addr);
    return addr;
}

void expect_decode_fail(std::vector<unsigned char> packet, const char* expected_error) {
    rnetch::gpux::OuterPacket decoded;
    std::string error;
    const bool ok = rnetch::gpux::decode_outer_packet(packet.data(), packet.size(), decoded, &error);
    assert(!ok);
    assert(error.find(expected_error) != std::string::npos);
}

void test_adaptive_feedback() {
    using namespace rnetch::gpux;
    AdaptiveMetrics m;
    AdaptiveFec a;
    std::uint64_t t = 1000000;
    std::uint64_t seq = 10;
    assert(a.choose(t).copies == 3);
    auto sample = [&](FeedbackKind kind, std::uint64_t delay) {
        (void)a.choose(t);
        a.sent(seq, t, kind, m);
        a.acknowledge(seq, 1, seq + 1, t + delay, m);
        ++seq;
        t += 20000;
    };
    // ACKing FEC-repaired sources must not teach a zero raw loss rate.
    for (int i = 0; i < 150; ++i) {
        sample(FeedbackKind::TripleData, 5000);
    }
    assert(m.wire_samples == 0 && a.choose(t).copies == 3);
    for (int i = 0; i < 130; ++i) {
        sample(FeedbackKind::Parity, 5000);
    }
    assert(a.choose(t).copies == 2);
    for (int i = 0; i < 900; ++i) {
        sample(FeedbackKind::Parity, 5000);
    }
    assert(a.choose(t).copies == 1);
    auto steady = a;
    // Ignore future ACKs, empty ACKs and the first apparent hole when
    // there is a later, reordered acknowledgement within the grace period.
    a.sent(seq, t, FeedbackKind::SingleData, m);
    a.sent(seq + 1, t + 3000, FeedbackKind::SingleData, m);
    a.acknowledge(seq + 2, 7, seq + 2, t + 6000, m);
    a.acknowledge(seq, 0, seq + 2, t + 7000, m);
    a.acknowledge(seq + 1, 1, seq + 2, t + 8000, m);
    assert(a.pending_count() == 2);
    a.acknowledge(seq, 1, seq + 2, t + 10000, m);
    a.acknowledge(seq, 1, seq + 2, t + 12000, m);
    assert(a.pending_count() == 0 && m.wire_samples == 1032 && m.wire_misses == 0);
    assert(a.choose(t + 14000).copies == 1);
    assert(a.choose(t + 100000).feedback_guard);
    assert(a.choose(t + 3000000).copies == 3);

    a = steady;
    sample(FeedbackKind::SingleData, 16000);
    sample(FeedbackKind::SingleData, 19000);
    assert(m.delay_alerts == 0);
    sample(FeedbackKind::SingleData, 19000);
    assert(m.delay_alerts == 1 && a.choose(t).predicted && a.choose(t).copies == 3);
    a = steady;
    a.sent(seq, t, FeedbackKind::SingleData, m);
    a.sent(seq + 1, t + 20000, FeedbackKind::SingleData, m);
    a.acknowledge(seq + 1, 1, seq + 2, t + 25000, m);
    assert(m.source_misses == 1 && m.wire_misses == 1 && a.choose(t + 30000).copies == 3);

    a = steady;
    a.sent(seq, t, FeedbackKind::Parity, m);
    a.sent(seq + 1, t + 5000, FeedbackKind::Parity, m);
    a.sent(seq + 2, t + 28000, FeedbackKind::Parity, m);
    a.acknowledge(seq + 2, 1, seq + 3, t + 33000, m);
    assert(m.wire_misses == 3 && m.source_misses == 1);
    assert(a.choose(t + 40000).copies == 3 && a.choose(t + 40000).predicted);
    a = steady;
    a.sent(seq, t, FeedbackKind::Parity, m);
    a.acknowledge(seq + 66, 1, seq + 67, t + 1000, m);
    assert(m.ambiguous == 1 && a.choose(t + 2000).feedback_guard);
    for (int i = 0; i < 500; ++i) {
        a.sent(seq + 67 + i, t + 3000 + i, FeedbackKind::Parity, m);
    }
    assert(a.pending_count() == 192 && m.ambiguous == 309);
    assert(a.choose(t + 9000).copies == 3);

    // A failed dual source must impose a full-copy reserve. ACKs, idle
    // time and parity do not spend it. Copies are counted per source.
    a = steady;
    a.sent(seq, t, FeedbackKind::DoubleData, m);
    a.sent(seq + 1, t + 21000, FeedbackKind::Parity, m);
    a.acknowledge(seq + 1, 1, seq + 2, t + 26000, m);
    assert(a.choose(t + 27000).budget_guard);
    assert(m.reduced_misses == 2);
    t += 4000000;
    seq += 2;
    for (int i = 0; i < 1100; ++i) {
        sample(FeedbackKind::Parity, 5000);
    }
    assert(a.choose(t).budget_guard);
    for (int i = 0; i < 1535; ++i) {
        sample(FeedbackKind::TripleData, 5000);
    }
    assert(a.choose(t).budget_guard);
    sample(FeedbackKind::TripleData, 5000);
    assert(a.choose(t).copies == 1);

    // Very high jitter causes reordering even with every sequence ACKed.
    const auto misses = m.wire_misses;
    for (int i = 0; i < 120; ++i) {
        sample(FeedbackKind::SingleData, i % 2 ? 19000 : 4000);
    }
    assert(a.choose(t).jitter_guard && m.wire_misses == misses);
    for (int i = 0; i < 420; ++i) {
        sample(FeedbackKind::TripleData, 5000);
    }
    assert(!a.choose(t).jitter_guard);
}

} // namespace

int main() {
    using namespace rnetch::gpux;
    test_adaptive_feedback();

    const auto chlo_payload = encode_chlo_payload(0x1234, "token");
    const auto packet = encode_outer_packet(PacketType::Chlo, 2, 0x1234, 7, 5, 0x03, chlo_payload);

    OuterPacket decoded;
    std::string error;
    assert(decode_outer_packet(packet.data(), packet.size(), decoded, &error));
    assert(decoded.packet_type == PacketType::Chlo);
    assert(decoded.path_id == 2);
    assert(decoded.connection_id == 0x1234);
    assert(decoded.packet_seq == 7);
    assert(decoded.ack_base == 5);
    assert(decoded.ack_bitmap == 0x03);

    Chlo chlo;
    assert(decode_chlo_payload(decoded.payload, chlo, &error));
    assert(chlo.connection_id == 0x1234);
    assert(chlo.token == "token");

    auto bad_magic = packet;
    bad_magic[0] = 0;
    expect_decode_fail(bad_magic, "magic");

    auto bad_version = packet;
    bad_version[4] = 99;
    expect_decode_fail(bad_version, "version");

    auto bad_type = packet;
    bad_type[5] = 99;
    expect_decode_fail(bad_type, "packet type");

    std::vector<unsigned char> short_packet(10, 0);
    expect_decode_fail(short_packet, "short");

    Chlo bad_chlo;
    assert(!decode_chlo_payload({1, 2, 3}, bad_chlo, &error));
    assert(error.find("short CHLO") != std::string::npos);

    const auto v4 = make_v4("127.0.0.1", 30000);
    const auto flow_payload = encode_flow_open_payload(9, reinterpret_cast<const sockaddr*>(&v4), 1, "opaque_fps");
    FlowOpen flow;
    assert(decode_flow_open_payload(flow_payload, flow, &error));
    assert(flow.flow_id == 9);
    assert(flow.remote_addr.ss_family == AF_INET);

    auto truncated_flow = flow_payload;
    truncated_flow.resize(6);
    assert(!decode_flow_open_payload(truncated_flow, flow, &error));

    const unsigned char body[] = {'h', 'i'};
    const auto inner_payload = encode_inner_datagram(9, 0, 8, body, sizeof(body));
    std::vector<InnerDatagram> inners;
    assert(decode_inner_datagrams(inner_payload, inners, &error));
    assert(inners.size() == 1);
    assert(inners[0].flow_id == 9);
    assert(inners[0].deadline_class == 8);
    assert(!inners[0].has_ttl_us);
    assert(inners[0].payload.size() == 2);

    const auto extended_inner_payload = encode_inner_datagram(10, 1, 6, body, sizeof(body), 1234);
    assert(decode_inner_datagrams(extended_inner_payload, inners, &error));
    assert(inners.size() == 1);
    assert(inners[0].flow_id == 10);
    assert(inners[0].direction == 1);
    assert(inners[0].deadline_class == 6);
    assert(inners[0].has_ttl_us);
    assert(inners[0].ttl_us == 1234);
    assert(inners[0].payload.size() == 2);

    auto truncated_inner = inner_payload;
    truncated_inner.pop_back();
    assert(!decode_inner_datagrams(truncated_inner, inners, &error));
    assert(error.find("truncated inner") != std::string::npos);

    AeadKey aead_key;
    const std::string token = "d521ac49d14ab6e1be4e4a0ac8c8d1b1221b91e97e617f02e18e81c56e4bb53c";
    ClientHandshake handshake;
    assert(handshake.start(token, 0x1234, &error));
    std::vector<unsigned char> server_hello;
    AeadKey server_key;
    TranscriptHash server_transcript{}, client_transcript{};
    assert(make_server_hello(token, handshake.hello(), server_hello, server_key, server_transcript, &error));
    assert(handshake.finish(server_hello.data(), server_hello.size(), aead_key, client_transcript, &error));
    assert(aead_key.key == server_key.key && aead_key.nonce_salt == server_key.nonce_salt);
    assert(server_transcript == client_transcript);
    std::vector<unsigned char> new_server_hello;
    AeadKey new_key;
    assert(make_server_hello(token, handshake.hello(), new_server_hello, new_key, server_transcript, &error));
    assert(new_key.key != aead_key.key);
    assert(!verify_client_hello(std::string(64, 'a'), handshake.hello(), &error));
    auto tampered_hello = handshake.hello();
    tampered_hello[14] ^= 1;
    assert(!verify_client_hello(token, tampered_hello, &error));
    assert(!valid_secure_token("short-password"));
    std::vector<unsigned char> encrypted_packet;
    assert(encode_protected_outer_packet(
        PacketType::Data,
        2,
        0x1234,
        8,
        7,
        0x03,
        aead_key,
        inner_payload,
        encrypted_packet,
        &error));
    assert(encrypted_packet[6] == kEncryptedPayloadFlag);
    assert(std::search(encrypted_packet.begin(), encrypted_packet.end(), body, body + sizeof(body)) == encrypted_packet.end());

    OuterPacket decrypted;
    assert(decode_protected_outer_packet(encrypted_packet.data(), encrypted_packet.size(), aead_key, decrypted, &error));
    assert(decrypted.packet_type == PacketType::Data);
    assert(decrypted.ack_base == 7);
    assert(decrypted.ack_bitmap == 0x03);
    assert(decrypted.payload == inner_payload);

    OuterPacket wrong_domain_decrypted;
    assert(!decode_protected_outer_packet(encrypted_packet.data(), encrypted_packet.size(), aead_key, wrong_domain_decrypted, &error, 1));

    AeadKey wrong_key;
    wrong_key = aead_key;
    wrong_key.key[0] ^= 1;
    assert(!decode_protected_outer_packet(encrypted_packet.data(), encrypted_packet.size(), wrong_key, decrypted, &error));
    assert(!encode_protected_outer_packet(PacketType::Data, 0, 0x1234, kMaxPacketSeq + 1,
        0, 0, aead_key, inner_payload, encrypted_packet, &error));
    assert(!decode_protected_outer_packet(packet.data(), packet.size(), aead_key, decrypted, &error));

    std::vector<FecSourcePacket> fec_sources{
        FecSourcePacket{0, 10, std::vector<unsigned char>{'a', 'b', 'c'}},
        FecSourcePacket{1, 11, std::vector<unsigned char>{'d', 'e'}},
        FecSourcePacket{2, 12, std::vector<unsigned char>{'f', 'g', 'h', 'i'}},
        FecSourcePacket{3, 13, std::vector<unsigned char>{'j'}},
    };
    const auto parity_payload = encode_fec_parity_payload(fec_sources);
    assert(!parity_payload.empty());
    FecParityPayload parity;
    assert(decode_fec_parity_payload(parity_payload, parity, &error));
    std::vector<FecSourcePacket> known_sources{fec_sources[0], fec_sources[1], fec_sources[3]};
    FecSourcePacket recovered;
    assert(recover_fec_payload(parity, known_sources, recovered, &error));
    assert(recovered.fec_index == 2);
    assert(recovered.packet_seq == 12);
    assert(recovered.payload == fec_sources[2].payload);

    const auto parity_packet = encode_outer_packet_with_fec(
        PacketType::Parity,
        2,
        0x1234,
        99,
        0,
        0,
        0x77,
        4,
        5,
        4,
        parity_payload);
    OuterPacket decoded_parity;
    assert(decode_outer_packet(parity_packet.data(), parity_packet.size(), decoded_parity, &error));
    assert(decoded_parity.packet_type == PacketType::Parity);
    assert(decoded_parity.fec_group_id == 0x77);
    assert(decoded_parity.fec_k == 4);
    assert(decoded_parity.fec_n == 5);
    assert(decoded_parity.fec_index == 4);

    std::cout << "gpux_protocol_tests passed" << std::endl;
    return 0;
}
