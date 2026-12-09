// Tests of the hashing: SHA-256 and MD5 through the Windows CNG.
//
// The MD5 digests are the published test values of RFC 1321 (appendix A.5)
// and the known answers of an independent implementation. They are identical
// to the digests of the own implementation that was removed in phase M3
// (the differential test of that phase compared 811 cases).
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include "meowsec/hash_calculator.hpp"

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::string bytesToHex(const std::vector<unsigned char>& bytes) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(bytes.size() * 2);
    for (const unsigned char byte : bytes) {
        hex += kDigits[byte >> 4];
        hex += kDigits[byte & 0x0F];
    }
    return hex;
}

} // namespace

int main() {
    // --- known SHA-256 vectors (NIST) --------------------------------------
    CHECK_EQ(meowsec::HashCalculator::sha256OfBuffer("", 0),
             std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    CHECK_EQ(meowsec::HashCalculator::sha256OfBuffer("abc", 3),
             std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    // --- the complete MD5 test suite of RFC 1321 (appendix A.5) ------------
    CHECK_EQ(meowsec::HashCalculator::md5OfBuffer("", 0), std::string("d41d8cd98f00b204e9800998ecf8427e"));
    CHECK_EQ(meowsec::HashCalculator::md5OfBuffer("a", 1), std::string("0cc175b9c0f1b6a831c399e269772661"));
    CHECK_EQ(meowsec::HashCalculator::md5OfBuffer("abc", 3), std::string("900150983cd24fb0d6963f7d28e17f72"));
    CHECK_EQ(meowsec::HashCalculator::md5OfBuffer("message digest", 14),
             std::string("f96b697d7cb7938d525a2f31aaf161d0"));
    CHECK_EQ(meowsec::HashCalculator::md5OfBuffer("abcdefghijklmnopqrstuvwxyz", 26),
             std::string("c3fcd3d76192e4007dfb496cca67e13b"));
    CHECK_EQ(meowsec::HashCalculator::md5OfBuffer("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                                                  62),
             std::string("d174ab98d277d9f5a5611c2c9f419d9f"));
    CHECK_EQ(meowsec::HashCalculator::md5OfBuffer("123456789012345678901234567890123456789012345678901234567890"
                                                   "12345678901234567890",
                                                   80),
             std::string("57edf4a22be3c955ac49da2e2107b67a"));

    // --- binary data --------------------------------------------------------
    {
        // All 256 byte values.
        std::vector<unsigned char> allBytes(256);
        for (std::size_t index = 0; index < allBytes.size(); ++index) {
            allBytes[index] = static_cast<unsigned char>(index);
        }
        CHECK_EQ(meowsec::HashCalculator::md5OfBuffer(allBytes.data(), allBytes.size()),
                 std::string("e2c865db4162bed963bfaa9ef6ac18f0"));

        // A pattern of 1000 bytes.
        std::vector<unsigned char> pattern(1000);
        for (std::size_t index = 0; index < pattern.size(); ++index) {
            pattern[index] = static_cast<unsigned char>((index * 31 + 7) & 0xFF);
        }
        CHECK_EQ(meowsec::HashCalculator::md5OfBuffer(pattern.data(), pattern.size()),
                 std::string("2b1e78d5765de9e10495a01412a1cf22"));
    }

    // --- the lengths around the block boundary (the padding) -----------------
    {
        const std::string filler(65, 'x');
        CHECK_EQ(meowsec::HashCalculator::md5OfBuffer(filler.data(), 64),
                 std::string("c1bb4f81d892b2d57947682aeb252456"));
        CHECK_EQ(meowsec::HashCalculator::md5OfBuffer(filler.data(), 65),
                 std::string("1bc932052302d074bdec39795fe00cf6"));
    }

    // --- streaming a file through the calculator ----------------------------
    const auto directory = meowtest::temporaryDirectory("hash");
    const auto file = meowtest::writeFile(directory / "sample.txt", "abc");
    const auto result = meowsec::HashCalculator::compute(file);
    CHECK(result.ok);
    CHECK_EQ(result.sha256,
             std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK_EQ(result.md5, std::string("900150983cd24fb0d6963f7d28e17f72"));
    CHECK_EQ(result.bytesProcessed, static_cast<std::uint64_t>(3));

    // --- empty file ---------------------------------------------------------
    {
        const auto emptyFile = meowtest::writeFile(directory / "empty.bin", "");
        const auto emptyResult = meowsec::HashCalculator::compute(emptyFile);
        CHECK(emptyResult.ok);
        CHECK_EQ(emptyResult.sha256,
                 std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        CHECK_EQ(emptyResult.md5, std::string("d41d8cd98f00b204e9800998ecf8427e"));
        CHECK_EQ(emptyResult.bytesProcessed, static_cast<std::uint64_t>(0));
    }

    // --- a missing file must fail honestly ----------------------------------
    {
        const auto missing = meowsec::HashCalculator::compute(directory / "does-not-exist.bin");
        CHECK(!missing.ok);
        CHECK(!missing.errorMessage.empty());
        CHECK_EQ(missing.errorMessage, std::string("cannot open file for reading"));
        CHECK(missing.sha256.empty());
        CHECK(missing.md5.empty());
    }

    // --- a directory is not a file ------------------------------------------
    {
        const auto directoryResult = meowsec::HashCalculator::compute(directory);
        CHECK(!directoryResult.ok);
        CHECK(!directoryResult.errorMessage.empty());
        CHECK(directoryResult.sha256.empty());
        CHECK(directoryResult.md5.empty());
    }

    // --- a larger file (> 1 MiB) exercises the streaming path ----------------
    {
        const std::string large(3 * 1024 * 1024, 'A');
        const auto largeFile = meowtest::writeFile(directory / "large.bin", large);
        const auto largeResult = meowsec::HashCalculator::compute(largeFile);
        CHECK(largeResult.ok);
        CHECK_EQ(largeResult.bytesProcessed, static_cast<std::uint64_t>(large.size()));
        CHECK_EQ(largeResult.sha256, meowsec::HashCalculator::sha256OfBuffer(large.data(), large.size()));
        CHECK_EQ(largeResult.md5, meowsec::HashCalculator::md5OfBuffer(large.data(), large.size()));
    }

    // --- a large binary file ------------------------------------------------
    {
        std::vector<unsigned char> data(1024 * 1024 + 1);
        for (std::size_t index = 0; index < data.size(); ++index) {
            data[index] = static_cast<unsigned char>((index * 17) & 0xFF);
        }
        const auto binaryFile = directory / "pattern.bin";
        {
            std::ofstream stream(binaryFile, std::ios::binary | std::ios::trunc);
            stream.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        }
        const auto binaryResult = meowsec::HashCalculator::compute(binaryFile);
        CHECK(binaryResult.ok);
        CHECK_EQ(binaryResult.md5, std::string("9d02bbef8a65c96396f961861672632c"));
        CHECK_EQ(binaryResult.bytesProcessed, static_cast<std::uint64_t>(data.size()));
    }

    // --- the digests are the lower case hexadecimal form --------------------
    {
        const std::string digest = meowsec::HashCalculator::md5OfBuffer("abc", 3);
        CHECK_EQ(digest.size(), static_cast<std::size_t>(32));
        for (const char character : digest) {
            CHECK((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f'));
        }
        const std::string sha = meowsec::HashCalculator::sha256OfBuffer("abc", 3);
        CHECK_EQ(sha.size(), static_cast<std::size_t>(64));
    }

    std::filesystem::remove_all(directory);
    return meowtest::summary("hash");
}
