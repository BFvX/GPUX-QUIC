#include "gpux_handshake.h"
#include <algorithm>
#include <cstring>

#ifdef _WIN32
#include <bcrypt.h>
#else
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#endif

namespace rnetch::gpux {
namespace {
using Bytes = std::vector<unsigned char>;
using Hash = std::array<unsigned char, 32>;

void wipe(unsigned char* data, std::size_t size) {
    volatile unsigned char* p = data;
    while (size--) *p++ = 0;
}
struct Secret {
    Bytes bytes;
    ~Secret() { wipe(bytes.data(), bytes.size()); }
};
bool fail(std::string* error, const char* message) {
    if (error) *error = message;
    return false;
}
int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
bool decode_psk(const std::string& token, Secret& psk, std::string* error) {
    if (!valid_secure_token(token)) return fail(error, "GPUX/2 token must be 64 hex characters from 32 random bytes");
    psk.bytes.resize(32);
    for (std::size_t i = 0; i < 32; ++i)
        psk.bytes[i] = static_cast<unsigned char>((hex_value(token[2*i]) << 4) | hex_value(token[2*i+1]));
    return true;
}
bool equal(const unsigned char* a, const unsigned char* b, std::size_t size) {
    unsigned char difference = 0;
    for (std::size_t i = 0; i < size; ++i) difference |= a[i] ^ b[i];
    return difference == 0;
}

// Native providers implement the primitives; this code only constructs the transcript.
bool digest(const Bytes& input, const Bytes* key, Hash& output, std::string* error) {
#ifdef _WIN32
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr,
            key ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0) < 0) return fail(error, "SHA256 provider failed");
    const bool ok = BCryptCreateHash(algorithm, &hash, nullptr, 0,
            key ? const_cast<PUCHAR>(key->data()) : nullptr,
            key ? static_cast<ULONG>(key->size()) : 0, 0) >= 0 &&
        BCryptHashData(hash, const_cast<PUCHAR>(input.data()), static_cast<ULONG>(input.size()), 0) >= 0 &&
        BCryptFinishHash(hash, output.data(), static_cast<ULONG>(output.size()), 0) >= 0;
    if (hash) BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
#else
    bool ok = false;
    if (key) {
        EVP_MAC* mac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
        EVP_MAC_CTX* ctx = mac ? EVP_MAC_CTX_new(mac) : nullptr;
        char name[] = "SHA256";
        OSSL_PARAM params[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, name, 0), OSSL_PARAM_construct_end() };
        std::size_t length = 0;
        ok = ctx && EVP_MAC_init(ctx, key->data(), key->size(), params) == 1 &&
            EVP_MAC_update(ctx, input.data(), input.size()) == 1 &&
            EVP_MAC_final(ctx, output.data(), &length, output.size()) == 1 && length == output.size();
        EVP_MAC_CTX_free(ctx);
        EVP_MAC_free(mac);
    } else {
        unsigned int length = 0;
        ok = EVP_Digest(input.data(), input.size(), output.data(), &length, EVP_sha256(), nullptr) == 1 && length == output.size();
    }
#endif
    return ok || fail(error, "SHA256/HMAC failed");
}
bool hkdf(const Bytes& salt, const Bytes& ikm, const char* info, unsigned char* output,
    std::size_t size, std::string* error) {
    Hash prk{};
    if (!digest(ikm, &salt, prk, error)) return false;
    Secret secret_key;
    secret_key.bytes.assign(prk.begin(), prk.end());
    wipe(prk.data(), prk.size());
    Secret previous;
    std::size_t done = 0;
    unsigned char counter = 1;
    while (done < size) {
        Secret input;
        input.bytes.reserve(previous.bytes.size() + std::strlen(info) + 1);
        input.bytes.insert(input.bytes.end(), previous.bytes.begin(), previous.bytes.end());
        input.bytes.insert(input.bytes.end(), info, info + std::strlen(info));
        input.bytes.push_back(counter++);
        Hash block{};
        if (!digest(input.bytes, &secret_key.bytes, block, error)) return false;
        const std::size_t count = std::min(block.size(), size - done);
        std::copy_n(block.begin(), count, output + done);
        done += count;
        previous.bytes.assign(block.begin(), block.end());
        wipe(block.data(), block.size());
    }
    return true;
}

class EphemeralKey {
public:
    ~EphemeralKey() {
#ifdef _WIN32
        if (key_) BCryptDestroyKey(key_);
        if (algorithm_) BCryptCloseAlgorithmProvider(algorithm_, 0);
#else
        EVP_PKEY_free(key_);
#endif
    }
    bool generate(Bytes& public_key, std::string* error) {
#ifdef _WIN32
        if (BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0) < 0 ||
            BCryptGenerateKeyPair(algorithm_, &key_, 256, 0) < 0 || BCryptFinalizeKeyPair(key_, 0) < 0)
            return fail(error, "P-256 key generation failed");
        std::array<unsigned char, sizeof(BCRYPT_ECCKEY_BLOB) + 64> blob{};
        ULONG length = 0;
        if (BCryptExportKey(key_, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(), static_cast<ULONG>(blob.size()), &length, 0) < 0 || length != blob.size())
            return fail(error, "P-256 public key export failed");
        public_key = {4};
        public_key.insert(public_key.end(), blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB), blob.end());
#else
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        char group[] = "prime256v1";
        OSSL_PARAM params[] = { OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0), OSSL_PARAM_construct_end() };
        bool ok = ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_CTX_set_params(ctx, params) == 1 && EVP_PKEY_generate(ctx, &key_) == 1;
        EVP_PKEY_CTX_free(ctx);
        public_key.resize(65);
        std::size_t length = 0;
        if (!ok || EVP_PKEY_get_octet_string_param(key_, OSSL_PKEY_PARAM_PUB_KEY, public_key.data(), public_key.size(), &length) != 1 || length != 65)
            return fail(error, "P-256 key generation/export failed");
#endif
        return true;
    }
    bool agree(const unsigned char* public_key, Secret& shared, std::string* error) {
        if (public_key[0] != 4) return fail(error, "invalid P-256 public key encoding");
        // Reserve for the subsequent PSK append before writing secret bytes.
        shared.bytes.reserve(64);
        shared.bytes.resize(32);
#ifdef _WIN32
        std::array<unsigned char, sizeof(BCRYPT_ECCKEY_BLOB) + 64> blob{};
        BCRYPT_ECCKEY_BLOB header{BCRYPT_ECDH_PUBLIC_P256_MAGIC, 32};
        std::memcpy(blob.data(), &header, sizeof(header));
        std::copy_n(public_key + 1, 64, blob.begin() + sizeof(header));
        BCRYPT_KEY_HANDLE peer = nullptr;
        BCRYPT_SECRET_HANDLE agreement = nullptr;
        ULONG length = 0;
        bool ok = BCryptImportKeyPair(algorithm_, nullptr, BCRYPT_ECCPUBLIC_BLOB, &peer,
            blob.data(), static_cast<ULONG>(blob.size()), 0) >= 0 &&
            BCryptSecretAgreement(key_, peer, &agreement, 0) >= 0 &&
            BCryptDeriveKey(agreement, BCRYPT_KDF_RAW_SECRET, nullptr, shared.bytes.data(), 32, &length, 0) >= 0 && length == 32;
        if (agreement) BCryptDestroySecret(agreement);
        if (peer) BCryptDestroyKey(peer);
        // CNG raw secrets are little endian; SEC1/OpenSSL/Rust use big endian.
        if (ok) std::reverse(shared.bytes.begin(), shared.bytes.end());
#else
        EVP_PKEY_CTX* import = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        EVP_PKEY* peer = nullptr;
        char group[] = "prime256v1";
        OSSL_PARAM params[] = { OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<unsigned char*>(public_key), 65), OSSL_PARAM_construct_end() };
        bool ok = import && EVP_PKEY_fromdata_init(import) == 1 && EVP_PKEY_fromdata(import, &peer, EVP_PKEY_PUBLIC_KEY, params) == 1;
        EVP_PKEY_CTX_free(import);
        EVP_PKEY_CTX* check = peer ? EVP_PKEY_CTX_new(peer, nullptr) : nullptr;
        ok = ok && check && EVP_PKEY_public_check(check) == 1;
        EVP_PKEY_CTX_free(check);
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key_, nullptr);
        std::size_t length = shared.bytes.size();
        ok = ok && ctx && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1 && EVP_PKEY_derive(ctx, shared.bytes.data(), &length) == 1 && length == 32;
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer);
#endif
        return ok || fail(error, "invalid peer key or P-256 agreement failed");
    }
private:
#ifdef _WIN32
    BCRYPT_ALG_HANDLE algorithm_{nullptr};
    BCRYPT_KEY_HANDLE key_{nullptr};
#else
    EVP_PKEY* key_{nullptr};
#endif
};

bool hello_header(const unsigned char* data, std::size_t size, unsigned char type, std::uint64_t& id) {
    if (size != kSecureHelloSize || std::memcmp(data, "GPUH", 4) != 0 || data[4] != 2 || data[5] != type) return false;
    id = 0;
    for (std::size_t i = 6; i < 14; ++i) id = (id << 8) | data[i];
    return true;
}
bool new_hello(unsigned char type, std::uint64_t id, EphemeralKey& ephemeral, Bytes& hello, std::string* error) {
    hello = {'G', 'P', 'U', 'H', 2, type};
    for (int shift = 56; shift >= 0; shift -= 8) hello.push_back(static_cast<unsigned char>(id >> shift));
    hello.resize(46);
    if (!secure_random(hello.data() + 14, 32, error)) return false;
    Bytes public_key;
    if (!ephemeral.generate(public_key, error)) return false;
    hello.insert(hello.end(), public_key.begin(), public_key.end());
    return true;
}
bool hello_mac(const Bytes& psk, const char* label, const Bytes& client, const Bytes& hello, Hash& mac, std::string* error) {
    Bytes input(label, label + std::strlen(label));
    input.insert(input.end(), client.begin(), client.end());
    input.insert(input.end(), hello.begin(), hello.end());
    return digest(input, &psk, mac, error);
}
bool session_key(const Bytes& psk, const Bytes& client, const Bytes& server, EphemeralKey& ephemeral,
    const unsigned char* peer, AeadKey& key, TranscriptHash& transcript, std::string* error) {
    Bytes messages = client;
    messages.insert(messages.end(), server.begin(), server.end());
    if (!digest(messages, nullptr, transcript, error)) return false;
    Secret ikm;
    if (!ephemeral.agree(peer, ikm, error)) return false;
    ikm.bytes.insert(ikm.bytes.end(), psk.begin(), psk.end());
    Secret material;
    material.bytes.resize(36);
    if (!hkdf(Bytes(transcript.begin(), transcript.end()), ikm.bytes, "GPUX/2 session", material.bytes.data(), 36, error)) return false;
    std::copy_n(material.bytes.begin(), 32, key.key.begin());
    std::copy_n(material.bytes.begin() + 32, 4, key.nonce_salt.begin());
    return true;
}
} // namespace

bool valid_secure_token(const std::string& token) {
    return token.size() == 64 && std::all_of(token.begin(), token.end(), [](char c) { return hex_value(c) >= 0; });
}
bool secure_random(unsigned char* output, std::size_t size, std::string* error) {
#ifdef _WIN32
    return BCryptGenRandom(nullptr, output, static_cast<ULONG>(size), BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0 || fail(error, "system RNG failed");
#else
    return RAND_bytes(output, static_cast<int>(size)) == 1 || fail(error, "system RNG failed");
#endif
}
bool secure_hello_id(const unsigned char* data, std::size_t size, std::uint64_t& id) {
    return hello_header(data, size, 1, id);
}
bool verify_client_hello(const std::string& token, const Bytes& hello, std::string* error) {
    std::uint64_t id = 0;
    if (!hello_header(hello.data(), hello.size(), 1, id)) return fail(error, "invalid GPUX/2 client hello");
    Secret psk;
    Hash mac{};
    if (!decode_psk(token, psk, error) || !hello_mac(psk.bytes, "GPUX/2 client hello", {}, Bytes(hello.begin(), hello.end() - 32), mac, error)) return false;
    return equal(mac.data(), hello.data() + 111, 32) || fail(error, "invalid client hello authentication");
}
bool make_server_hello(const std::string& token, const Bytes& client, Bytes& server,
    AeadKey& key, TranscriptHash& transcript, std::string* error) {
    if (!verify_client_hello(token, client, error)) return false;
    std::uint64_t id = 0;
    secure_hello_id(client.data(), client.size(), id);
    Secret psk;
    EphemeralKey ephemeral;
    Hash mac{};
    if (!decode_psk(token, psk, error) || !new_hello(2, id, ephemeral, server, error) ||
        !hello_mac(psk.bytes, "GPUX/2 server hello", client, server, mac, error)) return false;
    server.insert(server.end(), mac.begin(), mac.end());
    return session_key(psk.bytes, client, server, ephemeral, client.data() + 46, key, transcript, error);
}
struct ClientHandshake::Impl {
    Secret psk;
    std::unique_ptr<EphemeralKey> ephemeral;
    Bytes hello;
    std::uint64_t id{0};
};
ClientHandshake::ClientHandshake() : impl_(std::make_unique<Impl>()) {}
ClientHandshake::~ClientHandshake() = default;
bool ClientHandshake::start(const std::string& token, std::uint64_t id, std::string* error) {
    impl_ = std::make_unique<Impl>();
    impl_->id = id;
    impl_->ephemeral = std::make_unique<EphemeralKey>();
    Hash mac{};
    if (!decode_psk(token, impl_->psk, error) || !new_hello(1, id, *impl_->ephemeral, impl_->hello, error) ||
        !hello_mac(impl_->psk.bytes, "GPUX/2 client hello", {}, impl_->hello, mac, error)) return false;
    impl_->hello.insert(impl_->hello.end(), mac.begin(), mac.end());
    return true;
}
const Bytes& ClientHandshake::hello() const { return impl_->hello; }
bool ClientHandshake::finish(const unsigned char* reply, std::size_t size, AeadKey& key,
    TranscriptHash& transcript, std::string* error) {
    std::uint64_t id = 0;
    if (!impl_->ephemeral || !hello_header(reply, size, 2, id) || id != impl_->id)
        return fail(error, "invalid GPUX/2 server hello");
    Hash mac{};
    Bytes server(reply, reply + size);
    if (!hello_mac(impl_->psk.bytes, "GPUX/2 server hello", impl_->hello, Bytes(server.begin(), server.end() - 32), mac, error) ||
        !equal(mac.data(), server.data() + 111, 32)) return fail(error, "invalid server hello authentication");
    if (!session_key(impl_->psk.bytes, impl_->hello, server, *impl_->ephemeral, server.data() + 46, key, transcript, error)) return false;
    impl_->ephemeral.reset();
    wipe(impl_->psk.bytes.data(), impl_->psk.bytes.size());
    return true;
}
} // namespace rnetch::gpux
