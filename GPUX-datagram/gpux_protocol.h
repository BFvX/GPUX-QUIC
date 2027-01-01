#pragma once

#ifndef RNETCH_GPUX_PROTOCOL_H
#define RNETCH_GPUX_PROTOCOL_H

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rnetch::gpux {

constexpr std::uint32_t kMagic = 0x47505558; // "GPUX"
constexpr std::uint8_t kVersion = 1;
constexpr std::size_t kOuterHeaderSize = 47;
constexpr std::size_t kAuthTagSize = 16;
constexpr std::uint8_t kPlaintextValidationFlag = 0x01;
constexpr std::uint8_t kEncryptedPayloadFlag = 0x02;
constexpr std::size_t kAeadKeySize = 32;
constexpr std::size_t kNonceSaltSize = 4;
constexpr std::uint8_t kInnerExtendedDeadlineMarker = 0;
constexpr std::size_t kInnerLegacyHeaderSize = 8;
constexpr std::size_t kInnerExtendedHeaderSize = 13;

enum class PacketType : std::uint8_t {
    Chlo = 1,
    Data = 3,
    Ack = 4,
    Parity = 5,
    FlowOpen = 10,
    FlowClose = 11,
    Close = 13
};

struct OuterPacket {
    std::uint8_t version{0};
    PacketType packet_type{PacketType::Close};
    std::uint8_t flags{0};
    std::uint8_t path_id{0};
    std::uint64_t connection_id{0};
    std::uint64_t packet_seq{0};
    std::uint32_t send_time_us{0};
    std::uint64_t ack_base{0};
    std::uint64_t ack_bitmap{0};
    std::uint32_t fec_group_id{0};
    std::uint8_t fec_k{0};
    std::uint8_t fec_n{0};
    std::uint8_t fec_index{0};
    std::vector<unsigned char> payload;
    std::array<unsigned char, kAuthTagSize> auth_tag{};
};

struct InnerDatagram {
    std::uint32_t flow_id{0};
    std::uint8_t direction{0};
    std::uint8_t deadline_class{0};
    bool has_ttl_us{false};
    std::uint32_t ttl_us{0};
    std::vector<unsigned char> payload;
};

struct FlowOpen {
    std::uint32_t flow_id{0};
    std::uint8_t protocol{0};
    sockaddr_storage remote_addr{};
    int remote_addr_len{0};
    std::uint64_t creation_time_us{0};
    std::string profile;
};

struct Chlo {
    std::uint64_t connection_id{0};
    std::uint64_t timestamp_us{0};
    std::string token;
};

struct AeadKey {
    std::array<unsigned char, kAeadKeySize> key{};
    std::array<unsigned char, kNonceSaltSize> nonce_salt{};
    ~AeadKey() {
        volatile unsigned char* secret = key.data();
        for (std::size_t i = 0; i < key.size(); ++i) secret[i] = 0;
    }
};

struct FecSourcePacket {
    std::uint8_t fec_index{0};
    std::uint64_t packet_seq{0};
    std::vector<unsigned char> payload;
    std::uint64_t received_time_us{0};
};

struct FecParityPayload {
    struct SourceInfo {
        std::uint8_t fec_index{0};
        std::uint64_t packet_seq{0};
        std::uint16_t payload_len{0};
    };

    std::vector<SourceInfo> sources;
    std::vector<unsigned char> parity_bytes;
};

std::uint64_t now_us();
const char* packet_type_name(PacketType type);

std::vector<unsigned char> encode_outer_packet(
    PacketType packet_type,
    std::uint8_t path_id,
    std::uint64_t connection_id,
    std::uint64_t packet_seq,
    const std::vector<unsigned char>& payload);
std::vector<unsigned char> encode_outer_packet(
    PacketType packet_type,
    std::uint8_t path_id,
    std::uint64_t connection_id,
    std::uint64_t packet_seq,
    std::uint64_t ack_base,
    std::uint64_t ack_bitmap,
    const std::vector<unsigned char>& payload);
std::vector<unsigned char> encode_outer_packet_with_fec(
    PacketType packet_type,
    std::uint8_t path_id,
    std::uint64_t connection_id,
    std::uint64_t packet_seq,
    std::uint64_t ack_base,
    std::uint64_t ack_bitmap,
    std::uint32_t fec_group_id,
    std::uint8_t fec_k,
    std::uint8_t fec_n,
    std::uint8_t fec_index,
    const std::vector<unsigned char>& payload);

bool decode_outer_packet(const unsigned char* data, std::size_t len, OuterPacket& out, std::string* error = nullptr);

bool encode_protected_outer_packet(
    PacketType packet_type,
    std::uint8_t path_id,
    std::uint64_t connection_id,
    std::uint64_t packet_seq,
    std::uint64_t ack_base,
    std::uint64_t ack_bitmap,
    const AeadKey& key,
    const std::vector<unsigned char>& plaintext_payload,
    std::vector<unsigned char>& out,
    std::string* error = nullptr,
    std::uint8_t nonce_domain = 0);
bool encode_protected_outer_packet_with_fec(
    PacketType packet_type,
    std::uint8_t path_id,
    std::uint64_t connection_id,
    std::uint64_t packet_seq,
    std::uint64_t ack_base,
    std::uint64_t ack_bitmap,
    std::uint32_t fec_group_id,
    std::uint8_t fec_k,
    std::uint8_t fec_n,
    std::uint8_t fec_index,
    const AeadKey& key,
    const std::vector<unsigned char>& plaintext_payload,
    std::vector<unsigned char>& out,
    std::string* error = nullptr,
    std::uint8_t nonce_domain = 0);
bool decode_protected_outer_packet(
    const unsigned char* data,
    std::size_t len,
    const AeadKey& key,
    OuterPacket& out,
    std::string* error = nullptr,
    std::uint8_t nonce_domain = 0);

std::vector<unsigned char> encode_fec_parity_payload(const std::vector<FecSourcePacket>& sources);
bool decode_fec_parity_payload(const std::vector<unsigned char>& payload, FecParityPayload& out, std::string* error = nullptr);
bool recover_fec_payload(
    const FecParityPayload& parity,
    const std::vector<FecSourcePacket>& known_sources,
    FecSourcePacket& recovered,
    std::string* error = nullptr);

std::vector<unsigned char> encode_chlo_payload(std::uint64_t connection_id, const std::string& token);
std::vector<unsigned char> encode_flow_open_payload(
    std::uint32_t flow_id,
    const sockaddr* remote_addr,
    std::uint64_t creation_time_us,
    const std::string& profile);
std::vector<unsigned char> encode_flow_close_payload(std::uint32_t flow_id, std::uint8_t reason);
std::vector<unsigned char> encode_inner_datagram(
    std::uint32_t flow_id,
    std::uint8_t direction,
    std::uint8_t deadline_class,
    const unsigned char* payload,
    std::size_t payload_len);
std::vector<unsigned char> encode_inner_datagram(
    std::uint32_t flow_id,
    std::uint8_t direction,
    std::uint8_t deadline_class,
    const unsigned char* payload,
    std::size_t payload_len,
    std::uint32_t ttl_us);

bool decode_chlo_payload(const std::vector<unsigned char>& payload, Chlo& out, std::string* error = nullptr);
bool decode_flow_open_payload(const std::vector<unsigned char>& payload, FlowOpen& out, std::string* error = nullptr);
bool decode_flow_close_payload(const std::vector<unsigned char>& payload, std::uint32_t& flow_id, std::uint8_t& reason);
bool decode_inner_datagrams(const std::vector<unsigned char>& payload, std::vector<InnerDatagram>& out, std::string* error = nullptr);

std::string sockaddr_to_string(const sockaddr* addr);
int sockaddr_length(const sockaddr* addr);

} // namespace rnetch::gpux

#endif // RNETCH_GPUX_PROTOCOL_H
