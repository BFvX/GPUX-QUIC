#pragma once

#include "gpux_protocol.h"
#include <memory>

namespace rnetch::gpux {

// GPUX/2 requires a random 32-byte PSK encoded as 64 hexadecimal characters.
constexpr std::size_t kSecureHelloSize = 143;
constexpr std::uint8_t kSecureVersion = 2;
constexpr std::uint64_t kMaxPacketSeq = (1ULL << 48) - 1;
using TranscriptHash = std::array<unsigned char, 32>;

bool valid_secure_token(const std::string& token);
bool secure_random(unsigned char* output, std::size_t size, std::string* error = nullptr);
bool secure_hello_id(const unsigned char* data, std::size_t size, std::uint64_t& id);
bool verify_client_hello(const std::string& token, const std::vector<unsigned char>& hello, std::string* error);
bool make_server_hello(const std::string& token, const std::vector<unsigned char>& client_hello,
    std::vector<unsigned char>& server_hello, AeadKey& key, TranscriptHash& transcript, std::string* error);

class ClientHandshake {
public:
    ClientHandshake();
    ~ClientHandshake();
    ClientHandshake(const ClientHandshake&) = delete;
    ClientHandshake& operator=(const ClientHandshake&) = delete;
    bool start(const std::string& token, std::uint64_t id, std::string* error);
    const std::vector<unsigned char>& hello() const;
    // Consumes and destroys the ephemeral private key after successful agreement.
    bool finish(const unsigned char* reply, std::size_t size, AeadKey& key,
        TranscriptHash& transcript, std::string* error);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace rnetch::gpux
