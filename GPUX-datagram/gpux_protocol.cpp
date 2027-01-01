#include "gpux_protocol.h"
#include "gpux_handshake.h"

#ifdef _WIN32
#include <bcrypt.h>
#else
#include <openssl/evp.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstring>
#include <memory>
#include <sstream>

#ifdef _WIN32
#pragma comment(lib, "bcrypt.lib")
#endif

namespace {

void append_u8(std::vector<unsigned char>& out, std::uint8_t value) {
    out.push_back(value);
}

void append_u16_be(std::vector<unsigned char>& out, std::uint16_t value) {
    out.push_back(static_cast<unsigned char>((value >> 8) & 0xff));
    out.push_back(static_cast<unsigned char>(value & 0xff));
}

void append_u32_be(std::vector<unsigned char>& out, std::uint32_t value) {
    out.push_back(static_cast<unsigned char>((value >> 24) & 0xff));
    out.push_back(static_cast<unsigned char>((value >> 16) & 0xff));
    out.push_back(static_cast<unsigned char>((value >> 8) & 0xff));
    out.push_back(static_cast<unsigned char>(value & 0xff));
}

void append_u48_be(std::vector<unsigned char>& out, std::uint64_t value) {
    for (int shift = 40; shift >= 0; shift -= 8) {
        out.push_back(static_cast<unsigned char>((value >> shift) & 0xff));
    }
}

void append_u64_be(std::vector<unsigned char>& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<unsigned char>((value >> shift) & 0xff));
    }
}

std::uint16_t read_u16_be(const unsigned char* data) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[0]) << 8) |
                                      static_cast<std::uint16_t>(data[1]));
}

std::uint32_t read_u32_be(const unsigned char* data) {
    return (static_cast<std::uint32_t>(data[0]) << 24) |
           (static_cast<std::uint32_t>(data[1]) << 16) |
           (static_cast<std::uint32_t>(data[2]) << 8) |
           static_cast<std::uint32_t>(data[3]);
}

std::uint64_t read_u48_be(const unsigned char* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 6; ++i) {
        value = (value << 8) | data[i];
    }
    return value;
}

std::uint64_t read_u64_be(const unsigned char* data) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value = (value << 8) | data[i];
    }
    return value;
}

void set_error(std::string* error, const std::string& message) {
    if (error) {
        *error = message;
    }
}

#ifdef _WIN32
bool get_bcrypt_cached_algorithm(
    LPCWSTR algorithm_name,
    BCRYPT_ALG_HANDLE& algorithm,
    DWORD& object_length,
    std::string* error) {
    BCRYPT_ALG_HANDLE opened_algorithm = nullptr;
    DWORD queried_object_length = 0;
    DWORD result_length = 0;
    if (BCryptOpenAlgorithmProvider(&opened_algorithm, algorithm_name, nullptr, 0) < 0) {
        set_error(error, "BCryptOpenAlgorithmProvider failed");
        return false;
    }
    if (BCryptGetProperty(
            opened_algorithm,
            BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&queried_object_length),
            sizeof(queried_object_length),
            &result_length,
            0) < 0) {
        BCryptCloseAlgorithmProvider(opened_algorithm, 0);
        set_error(error, "BCryptGetProperty(object length) failed");
        return false;
    }

    algorithm = opened_algorithm;
    object_length = queried_object_length;
    return true;
}

BCRYPT_ALG_HANDLE cached_chacha20_poly1305_algorithm(DWORD& object_length, std::string* error) {
    static BCRYPT_ALG_HANDLE algorithm = nullptr;
    static DWORD cached_object_length = 0;
    static bool initialized = get_bcrypt_cached_algorithm(
        BCRYPT_CHACHA20_POLY1305_ALGORITHM,
        algorithm,
        cached_object_length,
        nullptr);
    if (!initialized || !algorithm) {
        set_error(error, "cached CHACHA20_POLY1305 provider initialization failed");
        return nullptr;
    }
    object_length = cached_object_length;
    return algorithm;
}

struct CachedBcryptSymmetricKey {
    BCRYPT_KEY_HANDLE handle{nullptr};
    std::array<unsigned char, rnetch::gpux::kAeadKeySize> key_material{};
    std::vector<unsigned char> object;
    DWORD object_length{0};
    bool ready{false};

    ~CachedBcryptSymmetricKey() {
        if (handle) {
            BCryptDestroyKey(handle);
        }
        SecureZeroMemory(key_material.data(), key_material.size());
        if (!object.empty()) SecureZeroMemory(object.data(), object.size());
    }

    bool ensure(
        BCRYPT_ALG_HANDLE algorithm,
        DWORD requested_object_length,
        const rnetch::gpux::AeadKey& material,
        std::string* error) {
        if (ready && handle && object_length == requested_object_length && key_material == material.key) {
            return true;
        }

        if (handle) {
            BCryptDestroyKey(handle);
            handle = nullptr;
        }
        ready = false;
        object_length = requested_object_length;
        object.assign(object_length, 0);
        key_material = material.key;

        if (BCryptGenerateSymmetricKey(
                algorithm,
                &handle,
                object.data(),
                object_length,
                const_cast<PUCHAR>(key_material.data()),
                static_cast<ULONG>(key_material.size()),
                0) < 0) {
            set_error(error, "BCryptGenerateSymmetricKey(CHACHA) failed");
            return false;
        }

        ready = true;
        return true;
    }
};

#else
struct EvpCipherContextDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const {
        EVP_CIPHER_CTX_free(ctx);
    }
};

EVP_CIPHER_CTX* thread_local_chacha_context(std::string* error) {
    thread_local std::unique_ptr<EVP_CIPHER_CTX, EvpCipherContextDeleter> ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        set_error(error, "EVP_CIPHER_CTX_new failed");
        return nullptr;
    }
    EVP_CIPHER_CTX_reset(ctx.get());
    return ctx.get();
}
#endif

std::vector<unsigned char> encode_outer_packet_with_flags(
    rnetch::gpux::PacketType packet_type,
    std::uint8_t flags,
    std::uint8_t path_id,
    std::uint64_t connection_id,
    std::uint64_t packet_seq,
    std::uint32_t timestamp_us,
    std::uint64_t ack_base,
    std::uint64_t ack_bitmap,
    std::uint32_t fec_group_id,
    std::uint8_t fec_k,
    std::uint8_t fec_n,
    std::uint8_t fec_index,
    const std::vector<unsigned char>& payload,
    const std::array<unsigned char, rnetch::gpux::kAuthTagSize>& auth_tag) {
    std::vector<unsigned char> packet;
    packet.reserve(rnetch::gpux::kOuterHeaderSize + payload.size() + rnetch::gpux::kAuthTagSize);

    append_u32_be(packet, rnetch::gpux::kMagic);
    append_u8(packet, flags == rnetch::gpux::kEncryptedPayloadFlag ? rnetch::gpux::kSecureVersion : rnetch::gpux::kVersion);
    append_u8(packet, static_cast<std::uint8_t>(packet_type));
    append_u8(packet, flags);
    append_u8(packet, path_id);
    append_u64_be(packet, connection_id);
    append_u48_be(packet, packet_seq);
    append_u32_be(packet, timestamp_us);
    append_u48_be(packet, ack_base);
    append_u64_be(packet, ack_bitmap);
    append_u32_be(packet, fec_group_id);
    append_u8(packet, fec_k);
    append_u8(packet, fec_n);
    append_u8(packet, fec_index);
    packet.insert(packet.end(), payload.begin(), payload.end());
    packet.insert(packet.end(), auth_tag.begin(), auth_tag.end());
    return packet;
}

std::vector<unsigned char> encode_outer_packet_with_flags(
    rnetch::gpux::PacketType packet_type,
    std::uint8_t flags,
    std::uint8_t path_id,
    std::uint64_t connection_id,
    std::uint64_t packet_seq,
    std::uint64_t ack_base,
    std::uint64_t ack_bitmap,
    std::uint32_t fec_group_id,
    std::uint8_t fec_k,
    std::uint8_t fec_n,
    std::uint8_t fec_index,
    const std::vector<unsigned char>& payload,
    const std::array<unsigned char, rnetch::gpux::kAuthTagSize>& auth_tag) {
    return encode_outer_packet_with_flags(
        packet_type,
        flags,
        path_id,
        connection_id,
        packet_seq,
        static_cast<std::uint32_t>(rnetch::gpux::now_us() & 0xffffffffu),
        ack_base,
        ack_bitmap,
        fec_group_id,
        fec_k,
        fec_n,
        fec_index,
        payload,
        auth_tag);
}

std::array<unsigned char, 12> make_nonce(
    const rnetch::gpux::AeadKey& key,
    std::uint8_t nonce_domain,
    std::uint8_t path_id,
    std::uint64_t packet_seq) {
    std::array<unsigned char, 12> nonce{};
    std::copy(key.nonce_salt.begin(), key.nonce_salt.end(), nonce.begin());
    nonce[4] = nonce_domain;
    nonce[5] = path_id;
    for (int i = 0; i < 6; ++i) {
        nonce[6 + i] = static_cast<unsigned char>((packet_seq >> ((5 - i) * 8)) & 0xff);
    }
    return nonce;
}

bool chacha20_poly1305_crypt(
    bool encrypt,
    const rnetch::gpux::AeadKey& key_material,
    const std::array<unsigned char, 12>& nonce,
    const unsigned char* aad,
    std::size_t aad_len,
    const std::vector<unsigned char>& input,
    std::vector<unsigned char>& output,
    std::array<unsigned char, rnetch::gpux::kAuthTagSize>& tag,
    std::string* error) {
#ifdef _WIN32
    DWORD object_length = 0;
    ULONG out_len = 0;

    BCRYPT_ALG_HANDLE alg = cached_chacha20_poly1305_algorithm(object_length, error);
    if (!alg) {
        return false;
    }

    bool ok = false;
    do {
        // Do not retain a closed session's key in a thread-local cache.
        CachedBcryptSymmetricKey key_cache;
        if (!key_cache.ensure(alg, object_length, key_material, error)) {
            break;
        }

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
        BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
        auth_info.pbNonce = const_cast<PUCHAR>(nonce.data());
        auth_info.cbNonce = static_cast<ULONG>(nonce.size());
        auth_info.pbAuthData = const_cast<PUCHAR>(aad);
        auth_info.cbAuthData = static_cast<ULONG>(aad_len);
        auth_info.pbTag = tag.data();
        auth_info.cbTag = static_cast<ULONG>(tag.size());

        output.assign(input.size(), 0);
        const NTSTATUS status = encrypt
            ? BCryptEncrypt(
                  key_cache.handle,
                  const_cast<PUCHAR>(input.data()),
                  static_cast<ULONG>(input.size()),
                  &auth_info,
                  nullptr,
                  0,
                  output.data(),
                  static_cast<ULONG>(output.size()),
                  &out_len,
                  0)
            : BCryptDecrypt(
                  key_cache.handle,
                  const_cast<PUCHAR>(input.data()),
                  static_cast<ULONG>(input.size()),
                  &auth_info,
                  nullptr,
                  0,
                  output.data(),
                  static_cast<ULONG>(output.size()),
                  &out_len,
                  0);
        if (status < 0) {
            set_error(error, encrypt ? "ChaCha20-Poly1305 encrypt failed" : "ChaCha20-Poly1305 decrypt/auth failed");
            break;
        }
        output.resize(out_len);
        ok = true;
    } while (false);

    return ok;
#else
    EVP_CIPHER_CTX* ctx = thread_local_chacha_context(error);
    if (!ctx) {
        return false;
    }

    bool ok = false;
    int out_len = 0;
    int final_len = 0;
    output.assign(input.size(), 0);

    do {
        if (encrypt) {
            if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1 ||
                EVP_EncryptInit_ex(ctx, nullptr, nullptr, key_material.key.data(), nonce.data()) != 1) {
                set_error(error, "ChaCha20-Poly1305 encrypt init failed");
                break;
            }
            if (aad_len > 0 && EVP_EncryptUpdate(ctx, nullptr, &out_len, aad, static_cast<int>(aad_len)) != 1) {
                set_error(error, "ChaCha20-Poly1305 encrypt AAD failed");
                break;
            }
            if (!input.empty() &&
                EVP_EncryptUpdate(ctx, output.data(), &out_len, input.data(), static_cast<int>(input.size())) != 1) {
                set_error(error, "ChaCha20-Poly1305 encrypt failed");
                break;
            }
            if (EVP_EncryptFinal_ex(ctx, output.data() + out_len, &final_len) != 1 ||
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, static_cast<int>(tag.size()), tag.data()) != 1) {
                set_error(error, "ChaCha20-Poly1305 encrypt final failed");
                break;
            }
        } else {
            if (EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) != 1 ||
                EVP_DecryptInit_ex(ctx, nullptr, nullptr, key_material.key.data(), nonce.data()) != 1) {
                set_error(error, "ChaCha20-Poly1305 decrypt init failed");
                break;
            }
            if (aad_len > 0 && EVP_DecryptUpdate(ctx, nullptr, &out_len, aad, static_cast<int>(aad_len)) != 1) {
                set_error(error, "ChaCha20-Poly1305 decrypt AAD failed");
                break;
            }
            if (!input.empty() &&
                EVP_DecryptUpdate(ctx, output.data(), &out_len, input.data(), static_cast<int>(input.size())) != 1) {
                set_error(error, "ChaCha20-Poly1305 decrypt failed");
                break;
            }
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, static_cast<int>(tag.size()), tag.data()) != 1 ||
                EVP_DecryptFinal_ex(ctx, output.data() + out_len, &final_len) != 1) {
                set_error(error, "ChaCha20-Poly1305 decrypt/auth failed");
                break;
            }
        }
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_reset(ctx);
    return ok;
#endif
}

} // namespace

namespace rnetch::gpux {

std::uint64_t now_us() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(now).count());
}

const char* packet_type_name(PacketType type) {
    switch (type) {
    case PacketType::Chlo:
        return "CHLO";
    case PacketType::Data:
        return "DATA";
    case PacketType::Ack:
        return "ACK";
    case PacketType::Parity:
        return "PARITY";
    case PacketType::FlowOpen:
        return "FLOW_OPEN";
    case PacketType::FlowClose:
        return "FLOW_CLOSE";
    case PacketType::Close:
        return "CLOSE";
    default:
        return "UNKNOWN";
    }
}

std::vector<unsigned char> encode_outer_packet(
    PacketType packet_type,
    std::uint8_t path_id,
    std::uint64_t connection_id,
    std::uint64_t packet_seq,
    const std::vector<unsigned char>& payload) {
    return encode_outer_packet(packet_type, path_id, connection_id, packet_seq, 0, 0, payload);
}

std::vector<unsigned char> encode_outer_packet(
    PacketType packet_type,
    std::uint8_t path_id,
    std::uint64_t connection_id,
    std::uint64_t packet_seq,
    std::uint64_t ack_base,
    std::uint64_t ack_bitmap,
    const std::vector<unsigned char>& payload) {
    std::array<unsigned char, kAuthTagSize> tag{};
    return encode_outer_packet_with_flags(
        packet_type,
        kPlaintextValidationFlag,
        path_id,
        connection_id,
        packet_seq,
        ack_base,
        ack_bitmap,
        0,
        0,
        0,
        0,
        payload,
        tag);
}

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
    const std::vector<unsigned char>& payload) {
    std::array<unsigned char, kAuthTagSize> tag{};
    return encode_outer_packet_with_flags(
        packet_type,
        kPlaintextValidationFlag,
        path_id,
        connection_id,
        packet_seq,
        ack_base,
        ack_bitmap,
        fec_group_id,
        fec_k,
        fec_n,
        fec_index,
        payload,
        tag);
}

bool decode_outer_packet(const unsigned char* data, std::size_t len, OuterPacket& out, std::string* error) {
    if (!data || len < kOuterHeaderSize + kAuthTagSize) {
        set_error(error, "short GPUX packet");
        return false;
    }
    if (read_u32_be(data) != kMagic) {
        set_error(error, "invalid GPUX magic");
        return false;
    }
    if ((data[4] != kVersion && data[4] != kSecureVersion) ||
        (data[4] == kVersion && data[6] != kPlaintextValidationFlag) ||
        (data[4] == kSecureVersion && data[6] != kEncryptedPayloadFlag)) {
        set_error(error, "unsupported GPUX version");
        return false;
    }

    const auto type = static_cast<PacketType>(data[5]);
    switch (type) {
    case PacketType::Chlo:
    case PacketType::Data:
    case PacketType::Ack:
    case PacketType::Parity:
    case PacketType::FlowOpen:
    case PacketType::FlowClose:
    case PacketType::Close:
        break;
    default:
        set_error(error, "unsupported GPUX packet type");
        return false;
    }

    out.version = data[4];
    out.packet_type = type;
    out.flags = data[6];
    out.path_id = data[7];
    out.connection_id = read_u64_be(data + 8);
    out.packet_seq = read_u48_be(data + 16);
    out.send_time_us = read_u32_be(data + 22);
    out.ack_base = read_u48_be(data + 26);
    out.ack_bitmap = read_u64_be(data + 32);
    out.fec_group_id = read_u32_be(data + 40);
    out.fec_k = data[44];
    out.fec_n = data[45];
    out.fec_index = data[46];
    out.payload.assign(data + kOuterHeaderSize, data + len - kAuthTagSize);
    std::copy(data + len - kAuthTagSize, data + len, out.auth_tag.begin());
    return true;
}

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
    std::string* error,
    std::uint8_t nonce_domain) {
    return encode_protected_outer_packet_with_fec(
        packet_type,
        path_id,
        connection_id,
        packet_seq,
        ack_base,
        ack_bitmap,
        0,
        0,
        0,
        0,
        key,
        plaintext_payload,
        out,
        error,
        nonce_domain);
}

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
    std::string* error,
    std::uint8_t nonce_domain) {
    if (packet_seq > kMaxPacketSeq || ack_base > kMaxPacketSeq) {
        set_error(error, "GPUX sequence exhausted; a fresh handshake is required");
        return false;
    }
    std::array<unsigned char, kAuthTagSize> tag{};
    const auto timestamp_us = static_cast<std::uint32_t>(now_us() & 0xffffffffu);
    const auto header_only = encode_outer_packet_with_flags(
        packet_type,
        kEncryptedPayloadFlag,
        path_id,
        connection_id,
        packet_seq,
        timestamp_us,
        ack_base,
        ack_bitmap,
        fec_group_id,
        fec_k,
        fec_n,
        fec_index,
        {},
        tag);
    std::vector<unsigned char> header(header_only.begin(), header_only.begin() + kOuterHeaderSize);
    std::vector<unsigned char> ciphertext;
    const auto nonce = make_nonce(key, nonce_domain, path_id, packet_seq);
    if (!chacha20_poly1305_crypt(
            true,
            key,
            nonce,
            header.data(),
            header.size(),
            plaintext_payload,
            ciphertext,
            tag,
            error)) {
        return false;
    }

    out = encode_outer_packet_with_flags(
        packet_type,
        kEncryptedPayloadFlag,
        path_id,
        connection_id,
        packet_seq,
        timestamp_us,
        ack_base,
        ack_bitmap,
        fec_group_id,
        fec_k,
        fec_n,
        fec_index,
        ciphertext,
        tag);
    return true;
}

bool decode_protected_outer_packet(
    const unsigned char* data,
    std::size_t len,
    const AeadKey& key,
    OuterPacket& out,
    std::string* error,
    std::uint8_t nonce_domain) {
    if (!decode_outer_packet(data, len, out, error)) {
        return false;
    }
    if (out.version != kSecureVersion || out.flags != kEncryptedPayloadFlag) {
        set_error(error, "GPUX/2 encrypted packet required");
        return false;
    }

    if (len < kOuterHeaderSize + kAuthTagSize) {
        set_error(error, "short encrypted GPUX packet");
        return false;
    }

    std::vector<unsigned char> plaintext;
    auto tag = out.auth_tag;
    const auto nonce = make_nonce(key, nonce_domain, out.path_id, out.packet_seq);
    if (!chacha20_poly1305_crypt(
            false,
            key,
            nonce,
            data,
            kOuterHeaderSize,
            out.payload,
            plaintext,
            tag,
            error)) {
        return false;
    }
    out.payload = std::move(plaintext);
    return true;
}

std::vector<unsigned char> encode_fec_parity_payload(const std::vector<FecSourcePacket>& sources) {
    std::vector<unsigned char> out;
    if (sources.empty() || sources.size() > 255) {
        return out;
    }

    std::size_t parity_len = 0;
    for (const auto& source : sources) {
        if (source.payload.size() > 0xffffu) {
            return {};
        }
        parity_len = std::max(parity_len, source.payload.size());
    }
    if (parity_len > 0xffffu) {
        return {};
    }

    std::vector<unsigned char> parity(parity_len, 0);
    for (const auto& source : sources) {
        for (std::size_t i = 0; i < source.payload.size(); ++i) {
            parity[i] ^= source.payload[i];
        }
    }

    append_u8(out, 1);
    append_u8(out, static_cast<std::uint8_t>(sources.size()));
    for (const auto& source : sources) {
        append_u8(out, source.fec_index);
        append_u48_be(out, source.packet_seq);
        append_u16_be(out, static_cast<std::uint16_t>(source.payload.size()));
    }
    append_u16_be(out, static_cast<std::uint16_t>(parity.size()));
    out.insert(out.end(), parity.begin(), parity.end());
    return out;
}

bool decode_fec_parity_payload(const std::vector<unsigned char>& payload, FecParityPayload& out, std::string* error) {
    out = {};
    if (payload.size() < 4) {
        set_error(error, "short FEC parity payload");
        return false;
    }
    if (payload[0] != 1) {
        set_error(error, "unsupported FEC parity payload version");
        return false;
    }
    const std::uint8_t source_count = payload[1];
    if (source_count == 0) {
        set_error(error, "empty FEC parity group");
        return false;
    }

    std::size_t offset = 2;
    const std::size_t metadata_len = static_cast<std::size_t>(source_count) * 9;
    if (payload.size() < offset + metadata_len + 2) {
        set_error(error, "truncated FEC parity metadata");
        return false;
    }
    out.sources.reserve(source_count);
    for (std::uint8_t i = 0; i < source_count; ++i) {
        FecParityPayload::SourceInfo info;
        info.fec_index = payload[offset++];
        info.packet_seq = read_u48_be(payload.data() + offset);
        offset += 6;
        info.payload_len = read_u16_be(payload.data() + offset);
        offset += 2;
        out.sources.push_back(info);
    }

    const std::uint16_t parity_len = read_u16_be(payload.data() + offset);
    offset += 2;
    if (payload.size() != offset + parity_len) {
        set_error(error, "truncated FEC parity bytes");
        return false;
    }
    out.parity_bytes.assign(payload.begin() + static_cast<std::ptrdiff_t>(offset), payload.end());
    return true;
}

bool recover_fec_payload(
    const FecParityPayload& parity,
    const std::vector<FecSourcePacket>& known_sources,
    FecSourcePacket& recovered,
    std::string* error) {
    recovered = {};
    if (parity.sources.empty()) {
        set_error(error, "empty FEC parity group");
        return false;
    }

    int missing_index = -1;
    FecParityPayload::SourceInfo missing_info;
    std::vector<unsigned char> data = parity.parity_bytes;
    for (const auto& info : parity.sources) {
        auto known_it = std::find_if(
            known_sources.begin(),
            known_sources.end(),
            [&](const FecSourcePacket& source) {
                return source.fec_index == info.fec_index;
            });
        if (known_it == known_sources.end()) {
            if (missing_index != -1) {
                set_error(error, "FEC group has more than one missing source");
                return false;
            }
            missing_index = info.fec_index;
            missing_info = info;
            continue;
        }
        if (known_it->payload.size() > data.size()) {
            set_error(error, "FEC source payload exceeds parity length");
            return false;
        }
        for (std::size_t i = 0; i < known_it->payload.size(); ++i) {
            data[i] ^= known_it->payload[i];
        }
    }

    if (missing_index == -1) {
        set_error(error, "FEC group has no missing source");
        return false;
    }
    if (missing_info.payload_len > data.size()) {
        set_error(error, "FEC recovered payload length exceeds parity length");
        return false;
    }

    recovered.fec_index = static_cast<std::uint8_t>(missing_index);
    recovered.packet_seq = missing_info.packet_seq;
    recovered.payload.assign(data.begin(), data.begin() + missing_info.payload_len);
    return true;
}

std::vector<unsigned char> encode_chlo_payload(std::uint64_t connection_id, const std::string& token) {
    std::vector<unsigned char> payload;
    append_u64_be(payload, connection_id);
    append_u64_be(payload, now_us());
    const auto token_len = static_cast<std::uint8_t>(std::min<std::size_t>(token.size(), 255));
    append_u8(payload, token_len);
    payload.insert(payload.end(), token.begin(), token.begin() + token_len);
    return payload;
}

std::vector<unsigned char> encode_flow_open_payload(
    std::uint32_t flow_id,
    const sockaddr* remote_addr,
    std::uint64_t creation_time_us,
    const std::string& profile) {
    std::vector<unsigned char> payload;
    append_u32_be(payload, flow_id);
    append_u8(payload, IPPROTO_UDP);

    if (remote_addr && remote_addr->sa_family == AF_INET) {
        const auto* v4 = reinterpret_cast<const sockaddr_in*>(remote_addr);
        append_u8(payload, 0x01);
        append_u16_be(payload, ntohs(v4->sin_port));
        const auto* addr = reinterpret_cast<const unsigned char*>(&v4->sin_addr);
        payload.insert(payload.end(), addr, addr + 4);
    } else if (remote_addr && remote_addr->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(remote_addr);
        append_u8(payload, 0x04);
        append_u16_be(payload, ntohs(v6->sin6_port));
        const auto* addr = reinterpret_cast<const unsigned char*>(&v6->sin6_addr);
        payload.insert(payload.end(), addr, addr + 16);
    } else {
        return {};
    }

    append_u64_be(payload, creation_time_us);
    const auto profile_len = static_cast<std::uint8_t>(std::min<std::size_t>(profile.size(), 255));
    append_u8(payload, profile_len);
    payload.insert(payload.end(), profile.begin(), profile.begin() + profile_len);
    return payload;
}

std::vector<unsigned char> encode_flow_close_payload(std::uint32_t flow_id, std::uint8_t reason) {
    std::vector<unsigned char> payload;
    append_u32_be(payload, flow_id);
    append_u8(payload, reason);
    return payload;
}

std::vector<unsigned char> encode_inner_datagram(
    std::uint32_t flow_id,
    std::uint8_t direction,
    std::uint8_t deadline_class,
    const unsigned char* payload,
    std::size_t payload_len) {
    std::vector<unsigned char> out;
    if ((!payload && payload_len > 0) || payload_len > 65535) {
        return out;
    }
    out.reserve(kInnerLegacyHeaderSize + payload_len);
    append_u32_be(out, flow_id);
    append_u8(out, direction);
    append_u16_be(out, static_cast<std::uint16_t>(payload_len));
    append_u8(out, deadline_class);
    if (payload_len > 0) {
        out.insert(out.end(), payload, payload + payload_len);
    }
    return out;
}

std::vector<unsigned char> encode_inner_datagram(
    std::uint32_t flow_id,
    std::uint8_t direction,
    std::uint8_t deadline_class,
    const unsigned char* payload,
    std::size_t payload_len,
    std::uint32_t ttl_us) {
    std::vector<unsigned char> out;
    if ((!payload && payload_len > 0) || payload_len > 65535) {
        return out;
    }
    out.reserve(kInnerExtendedHeaderSize + payload_len);
    append_u32_be(out, flow_id);
    append_u8(out, direction);
    append_u16_be(out, static_cast<std::uint16_t>(payload_len));
    append_u8(out, kInnerExtendedDeadlineMarker);
    append_u8(out, deadline_class);
    append_u32_be(out, ttl_us);
    if (payload_len > 0) {
        out.insert(out.end(), payload, payload + payload_len);
    }
    return out;
}

bool decode_chlo_payload(const std::vector<unsigned char>& payload, Chlo& out, std::string* error) {
    if (payload.size() < 17) {
        set_error(error, "short CHLO payload");
        return false;
    }

    std::size_t offset = 0;
    out.connection_id = read_u64_be(payload.data() + offset);
    offset += 8;
    out.timestamp_us = read_u64_be(payload.data() + offset);
    offset += 8;
    const std::uint8_t token_len = payload[offset++];
    if (offset + token_len > payload.size()) {
        set_error(error, "truncated CHLO token");
        return false;
    }
    out.token.assign(reinterpret_cast<const char*>(payload.data() + offset), token_len);
    return true;
}

bool decode_flow_open_payload(const std::vector<unsigned char>& payload, FlowOpen& out, std::string* error) {
    if (payload.size() < 8) {
        set_error(error, "short FLOW_OPEN payload");
        return false;
    }

    std::size_t offset = 0;
    out.flow_id = read_u32_be(payload.data() + offset);
    offset += 4;
    out.protocol = payload[offset++];
    const std::uint8_t atyp = payload[offset++];
    const std::uint16_t port = read_u16_be(payload.data() + offset);
    offset += 2;

    memset(&out.remote_addr, 0, sizeof(out.remote_addr));
    if (atyp == 0x01) {
        if (offset + 4 > payload.size()) {
            set_error(error, "truncated IPv4 FLOW_OPEN address");
            return false;
        }
        auto* v4 = reinterpret_cast<sockaddr_in*>(&out.remote_addr);
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        memcpy(&v4->sin_addr, payload.data() + offset, 4);
        offset += 4;
        out.remote_addr_len = sizeof(sockaddr_in);
    } else if (atyp == 0x04) {
        if (offset + 16 > payload.size()) {
            set_error(error, "truncated IPv6 FLOW_OPEN address");
            return false;
        }
        auto* v6 = reinterpret_cast<sockaddr_in6*>(&out.remote_addr);
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        memcpy(&v6->sin6_addr, payload.data() + offset, 16);
        offset += 16;
        out.remote_addr_len = sizeof(sockaddr_in6);
    } else {
        set_error(error, "unsupported FLOW_OPEN address type");
        return false;
    }

    if (offset + 9 > payload.size()) {
        set_error(error, "short FLOW_OPEN metadata");
        return false;
    }
    out.creation_time_us = read_u64_be(payload.data() + offset);
    offset += 8;
    const std::uint8_t profile_len = payload[offset++];
    if (offset + profile_len > payload.size()) {
        set_error(error, "truncated FLOW_OPEN profile");
        return false;
    }
    out.profile.assign(reinterpret_cast<const char*>(payload.data() + offset), profile_len);
    return true;
}

bool decode_flow_close_payload(const std::vector<unsigned char>& payload, std::uint32_t& flow_id, std::uint8_t& reason) {
    if (payload.size() < 5) {
        return false;
    }
    flow_id = read_u32_be(payload.data());
    reason = payload[4];
    return true;
}

bool decode_inner_datagrams(const std::vector<unsigned char>& payload, std::vector<InnerDatagram>& out, std::string* error) {
    out.clear();
    std::size_t offset = 0;
    while (offset + kInnerLegacyHeaderSize <= payload.size()) {
        InnerDatagram inner;
        inner.flow_id = read_u32_be(payload.data() + offset);
        offset += 4;
        inner.direction = payload[offset++];
        const std::uint16_t inner_len = read_u16_be(payload.data() + offset);
        offset += 2;
        inner.deadline_class = payload[offset++];
        if (inner.deadline_class == kInnerExtendedDeadlineMarker) {
            if (offset + 5 > payload.size()) {
                set_error(error, "truncated extended inner deadline");
                return false;
            }
            inner.deadline_class = payload[offset++];
            inner.ttl_us = read_u32_be(payload.data() + offset);
            offset += 4;
            inner.has_ttl_us = true;
        }
        if (offset + inner_len > payload.size()) {
            set_error(error, "truncated inner datagram");
            return false;
        }
        inner.payload.assign(payload.begin() + offset, payload.begin() + offset + inner_len);
        offset += inner_len;
        out.push_back(std::move(inner));
    }
    if (offset != payload.size()) {
        set_error(error, "trailing bytes in DATA payload");
        return false;
    }
    return true;
}

std::string sockaddr_to_string(const sockaddr* addr) {
    if (!addr) {
        return "<null>";
    }

    char text[INET6_ADDRSTRLEN] = {};
    std::uint16_t port = 0;
    if (addr->sa_family == AF_INET) {
        const auto* v4 = reinterpret_cast<const sockaddr_in*>(addr);
        inet_ntop(AF_INET, &v4->sin_addr, text, sizeof(text));
        port = ntohs(v4->sin_port);
    } else if (addr->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(addr);
        inet_ntop(AF_INET6, &v6->sin6_addr, text, sizeof(text));
        port = ntohs(v6->sin6_port);
    } else {
        return "<unsupported>";
    }

    std::ostringstream out;
    out << text << ":" << port;
    return out.str();
}

int sockaddr_length(const sockaddr* addr) {
    if (!addr) {
        return 0;
    }
    if (addr->sa_family == AF_INET) {
        return sizeof(sockaddr_in);
    }
    if (addr->sa_family == AF_INET6) {
        return sizeof(sockaddr_in6);
    }
    return 0;
}

} // namespace rnetch::gpux
