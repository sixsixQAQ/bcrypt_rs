#pragma once

extern "C" {
    int bcrypt_rs_hash(const char* passwd, char* passwd_hash, int passwd_hash_len);

    bool bcrypt_rs_verify(const char* passwd, const char* passwd_hash);
}
