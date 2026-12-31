/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* A C++ program that uses the library as another project would: it makes a key, signs with a
 * state, verifies, and refuses the signature of another message. */
#include <shrincs.h>
#include <shrincs_status_text.h>

#include <array>
#include <cstdio>
#include <string>

namespace {

shrincs_status Verify(const std::string &message, const unsigned char *signature, std::size_t signature_length,
                      const std::array<unsigned char, SHRINCS_PUBLIC_KEY_BYTES> &public_key) {
    return shrincs_verify(shrincs_engine_fastest(), reinterpret_cast<const unsigned char *>(message.data()),
                          message.size(), signature, signature_length, nullptr, 0, public_key.data(), public_key.size(),
                          nullptr, nullptr);
}

} // namespace

int main() {
    std::array<unsigned char, SHRINCS_SEED_BYTES> seed{};
    const std::array<unsigned char, SHRINCS_STRUCTURE_BYTES> structure{{SHRINCS_SHAPE_UNBALANCED, 3}};
    std::array<unsigned char, SHRINCS_SECRET_KEY_BYTES> secret_key{};
    std::array<unsigned char, SHRINCS_PUBLIC_KEY_BYTES> public_key{};
    std::array<unsigned char, SHRINCS_STATE_RECORD_BYTES> record{};
    std::array<unsigned char, SHRINCS_SIGNATURE_MAX_BYTES> signature{};
    std::size_t signature_length = 0;
    shrincs_reservation reservation;
    const std::string message = "signed by a C++ program";

    const bool is_signed =
        shrincs_generate_keys(shrincs_engine_fastest(), seed.data(), structure.data(), secret_key.data(),
                              public_key.data(), nullptr, nullptr) == SHRINCS_OK &&
        shrincs_state_record_create(shrincs_engine_fastest(), secret_key.data(), secret_key.size(), record.data(),
                                    nullptr) == SHRINCS_OK &&
        shrincs_state_reserve(record.data(), secret_key.data(), secret_key.size(), &reservation, nullptr) ==
            SHRINCS_OK &&
        shrincs_sign_stateful(shrincs_engine_fastest(), reinterpret_cast<const unsigned char *>(message.data()),
                              message.size(), nullptr, 0, secret_key.data(), secret_key.size(), &reservation,
                              signature.data(), signature.size(), &signature_length, nullptr) == SHRINCS_OK;
    if (!is_signed) {
        std::fprintf(stderr, "signing failed\n");
        return 1;
    }
    if (Verify(message, signature.data(), signature_length, public_key) != SHRINCS_OK) {
        std::fprintf(stderr, "a good signature was refused\n");
        return 1;
    }
    if (Verify("another message", signature.data(), signature_length, public_key) == SHRINCS_OK) {
        std::fprintf(stderr, "the signature of another message was accepted\n");
        return 1;
    }
    const shrincs_status refusal = Verify(message, signature.data(), 0, public_key);
    if (std::string("the signature is empty") != shrincs_status_text(refusal)) {
        std::fprintf(stderr, "the refusal says: %s\n", shrincs_status_text(refusal));
        return 1;
    }
    return 0;
}
