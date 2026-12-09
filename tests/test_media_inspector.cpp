// Comprehensive tests for the isolated MediaInfo audio/video format inspector
// (phase M14).
//
// Exercises:
//   - Audio stream metadata (WAV PCM)
//   - Video + audio stream metadata (AVI and MP4)
//   - Unsupported formats (text, empty, still PNG with 0 A/V streams)
//   - Malformed / truncated containers (WAV, AVI, MP4)
//   - Bounded streaming read budget -> explicit "partial" reporting
//   - Unicode paths and paths with spaces
//   - Controlled working directory isolation (never evidence folder)
//   - Missing helper, missing runtime DLLs, startup failure
//   - Timeout, crash, non-zero exit code, invalid JSON, oversized output
//   - Evidence SHA-256 unchanged before and after inspection
//   - End-to-end FileAnalyzer / BatchScanner / schema 1.1 compatibility
//   - Proof that MetadataExtractor chain (ExifTool -> Exiv2 -> built-in) is untouched
//   - Proof that meowsec.exe does not import mediainfo.dll or tinyxml2.dll

#include "meowsec/batch_scanner.hpp"
#include "meowsec/file_analyzer.hpp"
#include "meowsec/hash_calculator.hpp"
#include "meowsec/json.hpp"
#include "meowsec/media_inspector.hpp"
#include "meowsec/pe_inspector.hpp"
#include "meowsec/report_generator.hpp"
#include "meowsec/text.hpp"
#include "test_framework.hpp"
#include "test_helpers.hpp"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

namespace {

using namespace meowsec;
using namespace std::string_literals;

void appendU16LE(std::string& out, std::uint16_t v) {
    out.push_back(static_cast<char>(v & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
}

void appendU32LE(std::string& out, std::uint32_t v) {
    out.push_back(static_cast<char>(v & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 24) & 0xFFu));
}

void appendU16BE(std::string& out, std::uint16_t v) {
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
}

void appendU32BE(std::string& out, std::uint32_t v) {
    out.push_back(static_cast<char>((v >> 24) & 0xFFu));
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>(v & 0xFFu));
}

std::string riffChunk(const char tag[4], const std::string& data) {
    std::string out(tag, 4);
    appendU32LE(out, static_cast<std::uint32_t>(data.size()));
    out.append(data);
    if (data.size() % 2 != 0) {
        out.push_back('\0');
    }
    return out;
}

std::string riffList(const char tag[4], const std::string& data) {
    std::string payload(tag, 4);
    payload.append(data);
    return riffChunk("LIST", payload);
}

std::string mp4Box(const char tag[4], const std::string& payload) {
    std::string out;
    appendU32BE(out, static_cast<std::uint32_t>(8 + payload.size()));
    out.append(tag, 4);
    out.append(payload);
    return out;
}

// Valid 16-bit 44100 Hz stereo PCM WAV (0.1 s = 4410 frames = 17640 bytes).
std::string buildWavFixture() {
    std::string fmt;
    appendU16LE(fmt, 1);           // PCM
    appendU16LE(fmt, 2);           // 2 channels
    appendU32LE(fmt, 44100);       // sample rate
    appendU32LE(fmt, 44100 * 4);   // byte rate
    appendU16LE(fmt, 4);           // block align
    appendU16LE(fmt, 16);          // bits per sample
    const std::string pcm(4410 * 4, '\0');
    std::string body = "WAVE"s + riffChunk("fmt ", fmt) + riffChunk("data", pcm);
    return riffChunk("RIFF", body);
}

// Valid minimal RIFF AVI with 1 video stream (MJPG 320x240 25 fps) and 1 audio stream (PCM 44100 Hz 2ch 16-bit).
std::string buildAviFixture() {
    std::string avih;
    const std::uint32_t avihVals[14] = {40000, 500000, 0, 0x10, 25, 0, 2, 65536, 320, 240, 0, 0, 0, 0};
    for (std::uint32_t v : avihVals) appendU32LE(avih, v);

    std::string vStrh;
    vStrh.append("vidsMJPG", 8);
    appendU32LE(vStrh, 0); appendU16LE(vStrh, 0); appendU16LE(vStrh, 0); appendU32LE(vStrh, 0);
    appendU32LE(vStrh, 1); appendU32LE(vStrh, 25); appendU32LE(vStrh, 0); appendU32LE(vStrh, 25);
    appendU32LE(vStrh, 65536); appendU32LE(vStrh, 0); appendU32LE(vStrh, 0);
    appendU16LE(vStrh, 0); appendU16LE(vStrh, 0); appendU16LE(vStrh, 320); appendU16LE(vStrh, 240);

    std::string vStrf;
    appendU32LE(vStrf, 40); appendU32LE(vStrf, 320); appendU32LE(vStrf, 240);
    appendU16LE(vStrf, 1); appendU16LE(vStrf, 24); vStrf.append("MJPG", 4);
    appendU32LE(vStrf, 320 * 240 * 3);
    appendU32LE(vStrf, 0); appendU32LE(vStrf, 0); appendU32LE(vStrf, 0); appendU32LE(vStrf, 0);

    std::string aStrh;
    aStrh.append("auds\x01\x00\x00\x00", 8);
    appendU32LE(aStrh, 0); appendU16LE(aStrh, 0); appendU16LE(aStrh, 0); appendU32LE(aStrh, 0);
    appendU32LE(aStrh, 1); appendU32LE(aStrh, 44100); appendU32LE(aStrh, 0); appendU32LE(aStrh, 44100);
    appendU32LE(aStrh, 44100 * 4); appendU32LE(aStrh, 0); appendU32LE(aStrh, 4);
    appendU16LE(aStrh, 0); appendU16LE(aStrh, 0); appendU16LE(aStrh, 0); appendU16LE(aStrh, 0);

    std::string aStrf;
    appendU16LE(aStrf, 1); appendU16LE(aStrf, 2); appendU32LE(aStrf, 44100);
    appendU32LE(aStrf, 44100 * 4); appendU16LE(aStrf, 4); appendU16LE(aStrf, 16); appendU16LE(aStrf, 0);

    const std::string strlV = riffList("strl", riffChunk("strh", vStrh) + riffChunk("strf", vStrf));
    const std::string strlA = riffList("strl", riffChunk("strh", aStrh) + riffChunk("strf", aStrf));
    const std::string hdrl = riffList("hdrl", riffChunk("avih", avih) + strlV + strlA);
    const std::string movi = riffList("movi", riffChunk("00dc", "\xFF\xD8\xFF\xD9"s) +
                                              riffChunk("01wb", std::string(1764, '\0')));
    return riffChunk("RIFF", "AVI "s + hdrl + movi);
}

// Valid minimal ISO BMFF MP4 with 1 video track and 1 audio track (2 s).
std::string buildMp4Fixture() {
    std::string identityMatrix;
    const std::uint32_t mat[9] = {0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000};
    for (std::uint32_t m : mat) appendU32BE(identityMatrix, m);

    std::string ftypPayload = "isom"s;
    appendU32BE(ftypPayload, 512);
    ftypPayload.append("isomiso2avc1mp41");
    const std::string ftyp = mp4Box("ftyp", ftypPayload);

    std::string mvhd;
    mvhd.append(4, '\0');
    appendU32BE(mvhd, 0); appendU32BE(mvhd, 0);
    appendU32BE(mvhd, 1000); appendU32BE(mvhd, 2000);
    appendU32BE(mvhd, 0x00010000); appendU16BE(mvhd, 0x0100);
    mvhd.append(10, '\0');
    mvhd.append(identityMatrix);
    mvhd.append(24, '\0');
    appendU32BE(mvhd, 3);

    // Video track
    std::string tkhdV("\x00\x00\x00\x03", 4);
    appendU32BE(tkhdV, 0); appendU32BE(tkhdV, 0);
    appendU32BE(tkhdV, 1); appendU32BE(tkhdV, 0); appendU32BE(tkhdV, 2000);
    tkhdV.append(8, '\0');
    appendU16BE(tkhdV, 0); appendU16BE(tkhdV, 0); appendU16BE(tkhdV, 0); appendU16BE(tkhdV, 0);
    tkhdV.append(identityMatrix);
    appendU32BE(tkhdV, 640u << 16); appendU32BE(tkhdV, 480u << 16);

    std::string mdhdV(4, '\0');
    appendU32BE(mdhdV, 0); appendU32BE(mdhdV, 0); appendU32BE(mdhdV, 1000); appendU32BE(mdhdV, 2000);
    appendU16BE(mdhdV, 0x55C4); appendU16BE(mdhdV, 0);

    std::string hdlrV(8, '\0');
    hdlrV.append("vide", 4);
    hdlrV.append(12, '\0');
    hdlrV.append("VideoHandler\0", 13);

    std::string avc1(6, '\0');
    appendU16BE(avc1, 1); avc1.append(16, '\0');
    appendU16BE(avc1, 640); appendU16BE(avc1, 480);
    appendU32BE(avc1, 0x00480000); appendU32BE(avc1, 0x00480000);
    appendU32BE(avc1, 0); appendU16BE(avc1, 1);
    avc1.append(32, '\0'); appendU16BE(avc1, 0x0018); appendU16BE(avc1, 0xFFFF);

    std::string stsdV(4, '\0'); appendU32BE(stsdV, 1); stsdV.append(mp4Box("avc1", avc1));
    std::string sttsV(4, '\0'); appendU32BE(sttsV, 1); appendU32BE(sttsV, 50); appendU32BE(sttsV, 40);
    std::string emptyTable(8, '\0');
    std::string emptyStsz(12, '\0');
    const std::string stblV = mp4Box("stbl", mp4Box("stsd", stsdV) + mp4Box("stts", sttsV) +
                                             mp4Box("stsc", emptyTable) + mp4Box("stsz", emptyStsz) +
                                             mp4Box("stco", emptyTable));
    std::string vmhd("\x00\x00\x00\x01", 4); vmhd.append(8, '\0');
    const std::string trakV = mp4Box("trak", mp4Box("tkhd", tkhdV) +
                                             mp4Box("mdia", mp4Box("mdhd", mdhdV) + mp4Box("hdlr", hdlrV) +
                                                            mp4Box("minf", mp4Box("vmhd", vmhd) + stblV)));

    // Audio track
    std::string tkhdA("\x00\x00\x00\x03", 4);
    appendU32BE(tkhdA, 0); appendU32BE(tkhdA, 0);
    appendU32BE(tkhdA, 2); appendU32BE(tkhdA, 0); appendU32BE(tkhdA, 2000);
    tkhdA.append(8, '\0');
    appendU16BE(tkhdA, 0); appendU16BE(tkhdA, 0); appendU16BE(tkhdA, 0x0100); appendU16BE(tkhdA, 0);
    tkhdA.append(identityMatrix);
    appendU32BE(tkhdA, 0); appendU32BE(tkhdA, 0);

    std::string mdhdA(4, '\0');
    appendU32BE(mdhdA, 0); appendU32BE(mdhdA, 0); appendU32BE(mdhdA, 48000); appendU32BE(mdhdA, 96000);
    appendU16BE(mdhdA, 0x55C4); appendU16BE(mdhdA, 0);

    std::string hdlrA(8, '\0');
    hdlrA.append("soun", 4);
    hdlrA.append(12, '\0');
    hdlrA.append("SoundHandler\0", 13);

    std::string mp4a(6, '\0');
    appendU16BE(mp4a, 1); mp4a.append(8, '\0');
    appendU16BE(mp4a, 2); appendU16BE(mp4a, 16); appendU16BE(mp4a, 0); appendU16BE(mp4a, 0);
    appendU32BE(mp4a, 48000u << 16);

    std::string stsdA(4, '\0'); appendU32BE(stsdA, 1); stsdA.append(mp4Box("mp4a", mp4a));
    const std::string stblA = mp4Box("stbl", mp4Box("stsd", stsdA) + mp4Box("stts", emptyTable) +
                                             mp4Box("stsc", emptyTable) + mp4Box("stsz", emptyStsz) +
                                             mp4Box("stco", emptyTable));
    std::string smhd(8, '\0');
    const std::string trakA = mp4Box("trak", mp4Box("tkhd", tkhdA) +
                                             mp4Box("mdia", mp4Box("mdhd", mdhdA) + mp4Box("hdlr", hdlrA) +
                                                            mp4Box("minf", mp4Box("smhd", smhd) + stblA)));

    return ftyp + mp4Box("moov", mp4Box("mvhd", mvhd) + trakV + trakA) + mp4Box("mdat", std::string(32, '\0'));
}

std::filesystem::path fakeHelperPath() {
    std::wstring buf(MAX_PATH, L'\0');
    const DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    buf.resize(len);
    return std::filesystem::path(buf).parent_path() / "fake_media_helper.exe";
}

class ScopedEnvVar {
public:
    ScopedEnvVar(const wchar_t* name, const wchar_t* value) : name_(name) {
        wchar_t buf[512]{};
        const DWORD n = GetEnvironmentVariableW(name, buf, 512);
        if (n > 0 && n < 512) {
            hadPrevious_ = true;
            previous_ = buf;
        }
        SetEnvironmentVariableW(name, value);
    }
    ~ScopedEnvVar() {
        SetEnvironmentVariableW(name_.c_str(), hadPrevious_ ? previous_.c_str() : nullptr);
    }

private:
    std::wstring name_;
    bool hadPrevious_{false};
    std::wstring previous_;
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

void testDefaultsAndAvailability() {
    const MediaInspectionLimits defaults;
    CHECK_EQ(defaults.timeout.count(), 10000LL);
    CHECK_EQ(defaults.maxHelperOutputBytes, 4u * 1024u * 1024u);
    CHECK_EQ(defaults.maxReadBytes, 16ull * 1024ull * 1024ull);
    CHECK_EQ(defaults.maxSeeks, static_cast<std::size_t>(64));

#ifdef MEOWSEC_WITH_MEDIAINFO
    CHECK_EQ(mediaEngineVersion(), std::string("26.01"));
    CHECK(mediaHelperAvailable());
    CHECK(std::filesystem::is_regular_file(mediaHelperPath()));
#endif
}

void testAudioVideoStreamsAndIntegrity() {
#ifdef MEOWSEC_WITH_MEDIAINFO
    const auto dir = meowtest::temporaryDirectory("media-streams");
    const auto helper = mediaHelperPath();

    // 1. WAV PCM audio
    {
        const auto wav = meowtest::writeFile(dir / "audio.wav", buildWavFixture());
        const HashComputationResult before = HashCalculator::compute(wav);
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, helper);
        const HashComputationResult after = HashCalculator::compute(wav);

        CHECK_EQ(after.sha256, before.sha256);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK_EQ(out.engineVersion, std::string("26.01"));
        CHECK_EQ(json::asString(out.details.at("general").at("format")), std::string("Wave"));
        CHECK_EQ(json::asInteger(out.details.at("general").at("duration_ms")), 100LL);
        CHECK_EQ(json::asInteger(out.details.at("stream_counts").at("video")), 0LL);
        CHECK_EQ(json::asInteger(out.details.at("stream_counts").at("audio")), 1LL);
        const json::Value& audio0 = out.details.at("audio_streams").at(0);
        CHECK_EQ(json::asString(audio0.at("format")), std::string("PCM"));
        CHECK_EQ(json::asInteger(audio0.at("channels")), 2LL);
        CHECK_EQ(json::asInteger(audio0.at("sampling_rate")), 44100LL);
        CHECK_EQ(json::asInteger(audio0.at("bit_depth")), 16LL);
        CHECK(!json::asBoolean(out.details.at("truncated")));
    }

    // 2. AVI video + audio
    {
        const auto avi = meowtest::writeFile(dir / "clip.avi", buildAviFixture());
        const HashComputationResult before = HashCalculator::compute(avi);
        const MediaInspectionOutcome out = inspectMediaWithHelper(avi, helper);
        const HashComputationResult after = HashCalculator::compute(avi);

        CHECK_EQ(after.sha256, before.sha256);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK_EQ(json::asString(out.details.at("general").at("format")), std::string("AVI"));
        CHECK_EQ(json::asInteger(out.details.at("stream_counts").at("video")), 1LL);
        CHECK_EQ(json::asInteger(out.details.at("stream_counts").at("audio")), 1LL);
        const json::Value& video0 = out.details.at("video_streams").at(0);
        CHECK_EQ(json::asString(video0.at("codec_id")), std::string("MJPG"));
        CHECK_EQ(json::asInteger(video0.at("width")), 320LL);
        CHECK_EQ(json::asInteger(video0.at("height")), 240LL);
        CHECK_EQ(json::asString(video0.at("frame_rate")), std::string("25.000"));
        const json::Value& audio0 = out.details.at("audio_streams").at(0);
        CHECK_EQ(json::asString(audio0.at("format")), std::string("PCM"));
        CHECK_EQ(json::asInteger(audio0.at("sampling_rate")), 44100LL);
    }

    // 3. MP4 video + audio
    {
        const auto mp4 = meowtest::writeFile(dir / "movie.mp4", buildMp4Fixture());
        const HashComputationResult before = HashCalculator::compute(mp4);
        const MediaInspectionOutcome out = inspectMediaWithHelper(mp4, helper);
        const HashComputationResult after = HashCalculator::compute(mp4);

        CHECK_EQ(after.sha256, before.sha256);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK_EQ(json::asString(out.details.at("general").at("format")), std::string("MPEG-4"));
        CHECK_EQ(json::asString(out.details.at("general").at("codec_id")), std::string("isom"));
        CHECK_EQ(json::asInteger(out.details.at("stream_counts").at("video")), 1LL);
        CHECK_EQ(json::asInteger(out.details.at("stream_counts").at("audio")), 1LL);
    }

    std::filesystem::remove_all(dir);
#endif
}

void testUnsupportedMalformedBudgetAndUnicode() {
#ifdef MEOWSEC_WITH_MEDIAINFO
    const auto dir = meowtest::temporaryDirectory("media-edge");
    const auto helper = mediaHelperPath();

    // Unsupported: plain text, empty file, still PNG header
    {
        const auto txt = meowtest::writeFile(dir / "notes.txt", "plain text, not media\n");
        CHECK_EQ(static_cast<int>(inspectMediaWithHelper(txt, helper).status),
                 static_cast<int>(FormatExtractionStatus::Unsupported));

        const auto empty = meowtest::writeFile(dir / "empty.dat", "");
        CHECK_EQ(static_cast<int>(inspectMediaWithHelper(empty, helper).status),
                 static_cast<int>(FormatExtractionStatus::Unsupported));

        std::string png("\x89PNG\r\n\x1a\n", 8);
        png.append("\x00\x00\x00\x0dIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x00\x00\x00\x00\x3a\x7e\x9b\x55"
                   "\x00\x00\x00\x00IEND\xae\x42\x60\x82", 37);
        const auto pngPath = meowtest::writeFile(dir / "still.png", png);
        CHECK_EQ(static_cast<int>(inspectMediaWithHelper(pngPath, helper).status),
                 static_cast<int>(FormatExtractionStatus::Unsupported));
    }

    // Malformed / truncated containers
    {
        const auto truncWav = meowtest::writeFile(dir / "trunc.wav", buildWavFixture().substr(0, 20));
        CHECK_EQ(static_cast<int>(inspectMediaWithHelper(truncWav, helper).status),
                 static_cast<int>(FormatExtractionStatus::Malformed));

        const auto corruptAvi = meowtest::writeFile(
            dir / "corrupt.avi",
            "RIFF\xFF\xFF\xFF\xFF" "AVI LIST\xFF\xFF\xFF\xFF" "hdrl" + std::string(1024, '\xAA'));
        CHECK_EQ(static_cast<int>(inspectMediaWithHelper(corruptAvi, helper).status),
                 static_cast<int>(FormatExtractionStatus::Malformed));

        const auto truncMp4 = meowtest::writeFile(
            dir / "trunc.mp4",
            buildMp4Fixture().substr(0, 48));
        CHECK_EQ(static_cast<int>(inspectMediaWithHelper(truncMp4, helper).status),
                 static_cast<int>(FormatExtractionStatus::Malformed));
    }

    // Streaming read budget hit -> explicit "partial" status
    {
        const auto wav = meowtest::writeFile(dir / "budget.wav", buildWavFixture());
        MediaInspectionLimits tight;
        tight.maxReadBytes = 256;
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, helper, tight);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Partial));
        CHECK(json::asBoolean(out.details.at("truncated")));
        CHECK(json::asBoolean(out.details.at("streaming").at("read_budget_hit")));
        CHECK_EQ(json::asInteger(out.details.at("streaming").at("bytes_fed")), 256LL);
        CHECK(!out.notes.empty());
    }

    // Unicode path + spaces
    {
        const auto uniPath = meowtest::writeFile(
            dir / "case folder 2026" / std::filesystem::path(L"r\u00e9sum\u00e9 \u6587\u4ef6.wav"),
            buildWavFixture());
        const HashComputationResult before = HashCalculator::compute(uniPath);
        const MediaInspectionOutcome out = inspectMediaWithHelper(uniPath, helper);
        const HashComputationResult after = HashCalculator::compute(uniPath);
        CHECK_EQ(after.sha256, before.sha256);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Ok));
        CHECK_EQ(json::asString(out.details.at("general").at("format")), std::string("Wave"));
    }

    std::filesystem::remove_all(dir);
#endif
}

void testHelperFailureModesAndWorkingDirectory() {
    const auto dir = meowtest::temporaryDirectory("media-failures");
    const auto wav = meowtest::writeFile(dir / "sample.wav", buildWavFixture());

    // Missing helper
    {
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, dir / "missing_helper.exe");
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::ToolUnavailable));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_not_found"));
    }

    // Startup failure (invalid non-PE binary)
    {
        const auto badExe = meowtest::writeFile(dir / "bad.exe", "not a valid executable");
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, badExe);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::ToolUnavailable));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_not_started"));
    }

#ifdef MEOWSEC_WITH_MEDIAINFO
    // Isolated copy of real helper without mediainfo.dll / tinyxml2.dll
    {
        const auto isolatedDir = dir / "isolated-helper";
        std::filesystem::create_directories(isolatedDir);
        const auto isolatedHelper = isolatedDir / "meowsec_media_helper.exe";
        std::filesystem::copy_file(mediaHelperPath(), isolatedHelper,
                                   std::filesystem::copy_options::overwrite_existing);
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, isolatedHelper);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::ToolUnavailable));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_runtime_missing"));
    }
#endif

    const auto fake = fakeHelperPath();
    if (!std::filesystem::is_regular_file(fake)) {
        std::filesystem::remove_all(dir);
        return;
    }

    // Controlled working directory: helper must start in helper.parent_path(), not evidence dir.
    {
        ScopedEnvVar env(L"MEOWSEC_FAKE_MEDIA_MODE", L"echo-cwd");
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Ok));
        const std::string reportedCwd = json::asString(out.details.at("general").at("cwd"));
        const std::string expectedCwd = text::pathToUtf8(fake.parent_path());
        CHECK_EQ(text::toLowerAscii(reportedCwd), text::toLowerAscii(expectedCwd));
    }

    // Timeout
    {
        ScopedEnvVar env(L"MEOWSEC_FAKE_MEDIA_MODE", L"hang");
        MediaInspectionLimits limits;
        limits.timeout = std::chrono::milliseconds(400);
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, fake, limits);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::TimedOut));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_timeout"));
    }

    // Crash and non-zero exit codes
    for (const wchar_t* failMode : {L"crash", L"exit-code", L"exit-code-with-ok-json"}) {
        ScopedEnvVar env(L"MEOWSEC_FAKE_MEDIA_MODE", failMode);
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Failed));
        CHECK(!out.errors.empty());
    }

    // Invalid JSON
    for (const wchar_t* badMode : {L"garbage", L"empty", L"non-object", L"missing-status"}) {
        ScopedEnvVar env(L"MEOWSEC_FAKE_MEDIA_MODE", badMode);
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Failed));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("invalid_helper_output"));
    }

    // Oversized stdout (> 4 MiB)
    {
        ScopedEnvVar env(L"MEOWSEC_FAKE_MEDIA_MODE", L"huge");
        const MediaInspectionOutcome out = inspectMediaWithHelper(wav, fake);
        CHECK_EQ(static_cast<int>(out.status), static_cast<int>(FormatExtractionStatus::Failed));
        CHECK(!out.errors.empty());
        CHECK_EQ(out.errors[0].code, std::string("helper_output_too_large"));
    }

    std::filesystem::remove_all(dir);
}

void testAnalyzerIntegrationSchemaAndLinkageIsolation() {
    const auto dir = meowtest::temporaryDirectory("media-integration");
    const auto wav = meowtest::writeFile(dir / "voice.wav", buildWavFixture());
    const auto avi = meowtest::writeFile(dir / "clip.avi", buildAviFixture());

    FileAnalyzer analyzer;
    AnalysisOptions opts;

    const HashComputationResult wavBefore = HashCalculator::compute(wav);
    const FileAnalysis wavAnalysis = analyzer.analyze(wav, opts);
    const HashComputationResult wavAfter = HashCalculator::compute(wav);

    CHECK_EQ(wavAfter.sha256, wavBefore.sha256);
    CHECK(wavAnalysis.status != AnalysisStatus::Failed);
    // Metadata provider chain (ExifTool -> Exiv2 -> built-in) is untouched: WAV uses builtin.
    CHECK_EQ(wavAnalysis.metadata.provider, std::string("builtin"));
    CHECK(wavAnalysis.formatExtraction.has_value());
    if (wavAnalysis.formatExtraction.has_value()) {
        CHECK_EQ(wavAnalysis.formatExtraction->engine, std::string("mediainfo"));
#ifdef MEOWSEC_WITH_MEDIAINFO
        CHECK_EQ(static_cast<int>(wavAnalysis.formatExtraction->status),
                 static_cast<int>(FormatExtractionStatus::Ok));
        CHECK_EQ(wavAnalysis.formatExtraction->engineVersion, std::string("26.01"));
        CHECK_EQ(json::asString(wavAnalysis.formatExtraction->details.at("general").at("format")),
                 std::string("Wave"));
#endif
    }

    const FileAnalysis aviAnalysis = analyzer.analyze(avi, opts);
    CHECK(aviAnalysis.formatExtraction.has_value());
    if (aviAnalysis.formatExtraction.has_value()) {
        CHECK_EQ(aviAnalysis.formatExtraction->engine, std::string("mediainfo"));
#ifdef MEOWSEC_WITH_MEDIAINFO
        CHECK_EQ(static_cast<int>(aviAnalysis.formatExtraction->status),
                 static_cast<int>(FormatExtractionStatus::Ok));
        CHECK_EQ(json::asInteger(aviAnalysis.formatExtraction->details.at("stream_counts").at("video")), 1LL);
        CHECK_EQ(json::asInteger(aviAnalysis.formatExtraction->details.at("stream_counts").at("audio")), 1LL);
#endif
    }

    // Schema 1.1 unchanged for analyze and batch.
    ReportContext ctx;
    ctx.command = "analyze";
    ctx.target = wavAnalysis.file.path;
    ctx.targetType = "file";
    const json::Value single = ReportGenerator::buildFileReport(wavAnalysis, ctx);
    CHECK_EQ(json::asString(single.at("schema_version")), std::string("1.1"));
    CHECK_EQ(json::asString(single.at("results").at(0).at("format_extraction").at("engine")),
             std::string("mediainfo"));

    BatchScanner scanner;
    BatchOptions batchOpts;
    const BatchResult batch = scanner.scan(dir, batchOpts);
    CHECK_EQ(batch.files.size(), static_cast<std::size_t>(2));
    ctx.command = "batch";
    ctx.target = dir;
    ctx.targetType = "directory";
    const json::Value batchReport = ReportGenerator::buildBatchReport(batch, ctx);
    CHECK_EQ(json::asString(batchReport.at("schema_version")), std::string("1.1"));

    // Proof that meowsec.exe does NOT link mediainfo.dll or tinyxml2.dll,
    // while meowsec_media_helper.exe DOES link mediainfo.dll.
#ifdef MEOWSEC_EXE_PATH
    const std::filesystem::path mainExe(MEOWSEC_EXE_PATH);
    if (std::filesystem::exists(mainExe)) {
        PeInspector pe;
        const FormatExtractionResult mainPe = pe.inspect(mainExe);
        const json::Value* imports = json::find(mainPe.details, "imports");
        if (imports != nullptr && imports->is_object()) {
            const json::Value* dlls = json::find(*imports, "dlls");
            if (dlls != nullptr && dlls->is_array()) {
                bool linksMediaInfo = false;
                bool linksTinyXml = false;
                for (const json::Value& dll : *dlls) {
                    const std::string name = json::asString(dll.at("name"));
                    if (name == "MEDIAINFO.DLL") linksMediaInfo = true;
                    if (name == "TINYXML2.DLL") linksTinyXml = true;
                }
                CHECK(!linksMediaInfo);
                CHECK(!linksTinyXml);
            }
        }
#ifdef MEOWSEC_WITH_MEDIAINFO
        const std::filesystem::path helperExe = mediaHelperPath();
        if (std::filesystem::exists(helperExe)) {
            const FormatExtractionResult helperPe = pe.inspect(helperExe);
            const json::Value* hImports = json::find(helperPe.details, "imports");
            bool helperLinksMediaInfo = false;
            if (hImports != nullptr && hImports->is_object()) {
                const json::Value* dlls = json::find(*hImports, "dlls");
                if (dlls != nullptr && dlls->is_array()) {
                    for (const json::Value& dll : *dlls) {
                        if (json::asString(dll.at("name")) == "MEDIAINFO.DLL") {
                            helperLinksMediaInfo = true;
                        }
                    }
                }
            }
            CHECK(helperLinksMediaInfo);
        }
#endif
    }
#endif

    std::filesystem::remove_all(dir);
}

} // namespace

int main() {
    meowtest::redirectHistoryToTemporaryFile();

    testDefaultsAndAvailability();
    testAudioVideoStreamsAndIntegrity();
    testUnsupportedMalformedBudgetAndUnicode();
    testHelperFailureModesAndWorkingDirectory();
    testAnalyzerIntegrationSchemaAndLinkageIsolation();

    return meowtest::summary("media_inspector");
}
