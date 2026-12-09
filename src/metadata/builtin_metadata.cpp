// Built-in metadata provider.
//
// It extracts information that MeowSec can determine without any external
// tool: PE header facts, image dimensions and a few container properties.
#include "meowsec/metadata_extractor.hpp"

#include "meowsec/pe_metadata.hpp"

#include <cstdio>
#include <fstream>
#include <sstream>

namespace meowsec {

namespace {

class BuiltinMetadataProvider final : public IMetadataProvider {
public:
    [[nodiscard]] std::string name() const override { return "builtin"; }

    [[nodiscard]] bool available() const override { return true; }

    [[nodiscard]] std::string statusText() const override {
        return "built-in metadata reader (PE headers, image headers, PDF header)";
    }

    [[nodiscard]] MetadataBundle extract(const std::filesystem::path& file) override {
        MetadataBundle bundle;
        bundle.provider = "builtin";
        bundle.extracted = true;

        std::ifstream stream(file, std::ios::binary);
        if (!stream) {
            bundle.extracted = false;
            bundle.notes.emplace_back("cannot open the file for reading");
            return bundle;
        }

        std::string head(1 << 16, '\0');
        stream.read(head.data(), static_cast<std::streamsize>(head.size()));
        head.resize(static_cast<std::size_t>(stream.gcount()));

        const auto pe = parsePeMetadata(head);
        if (pe.has_value()) {
            json::Value fields = json::Value::object();
            fields["PE.Machine"] = pe->machine;
            fields["PE.MachineName"] = pe->machineName;
            fields["PE.NumberOfSections"] = static_cast<long long>(pe->numberOfSections);
            fields["PE.TimeDateStamp"] = pe->timeDateStampUtc;
            fields["PE.TimeDateStampRaw"] = static_cast<long long>(pe->timeDateStampRaw);
            fields["PE.Characteristics"] = pe->characteristics;
            fields["PE.Subsystem"] = pe->subsystem;
            fields["PE.LinkerVersion"] = pe->linkerVersion;
            fields["PE.ImageBase"] = pe->imageBase;
            fields["PE.AddressOfEntryPoint"] = pe->entryPoint;
            if (!pe->dllCharacteristics.empty()) {
                fields["PE.DllCharacteristics"] = pe->dllCharacteristics;
            }
            json::Value sections = json::Value::array();
            for (const auto& section : pe->sections) {
                json::Value entry = json::Value::object();
                entry["Name"] = section.name;
                entry["VirtualSize"] = static_cast<long long>(section.virtualSize);
                entry["RawSize"] = static_cast<long long>(section.rawSize);
                entry["Characteristics"] = static_cast<long long>(section.characteristics);
                sections.push_back(std::move(entry));
            }
            fields["PE.Sections"] = std::move(sections);
            bundle.fields = std::move(fields);
            for (const auto& note : pe->notes) {
                bundle.notes.push_back(note);
            }
            return bundle;
        }

        // Image dimensions for the most common raster formats.
        json::Value fields = json::Value::object();
        if (head.size() > 24 && head.compare(0, 8, "\x89PNG\r\n\x1a\n", 8) == 0 && head.compare(12, 4, "IHDR") == 0) {
            const unsigned width = (static_cast<unsigned char>(head[16]) << 24) |
                                   (static_cast<unsigned char>(head[17]) << 16) |
                                   (static_cast<unsigned char>(head[18]) << 8) |
                                   static_cast<unsigned char>(head[19]);
            const unsigned height = (static_cast<unsigned char>(head[20]) << 24) |
                                    (static_cast<unsigned char>(head[21]) << 16) |
                                    (static_cast<unsigned char>(head[22]) << 8) |
                                    static_cast<unsigned char>(head[23]);
            fields["Image.Width"] = static_cast<long long>(width);
            fields["Image.Height"] = static_cast<long long>(height);
            fields["Image.Format"] = "PNG";
        } else if (head.size() > 4 && head.compare(0, 3, "\xFF\xD8\xFF", 3) == 0) {
            fields["Image.Format"] = "JPEG";
            std::size_t offset = 2;
            while (offset + 9 < head.size()) {
                if (static_cast<unsigned char>(head[offset]) != 0xFF) {
                    ++offset;
                    continue;
                }
                const unsigned char marker = static_cast<unsigned char>(head[offset + 1]);
                if (marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
                    offset += 2;
                    continue;
                }
                const unsigned length = (static_cast<unsigned char>(head[offset + 2]) << 8) |
                                        static_cast<unsigned char>(head[offset + 3]);
                const bool isSof = (marker >= 0xC0 && marker <= 0xCF) && marker != 0xC4 && marker != 0xC8 &&
                                   marker != 0xCC;
                if (isSof && offset + 9 < head.size()) {
                    const unsigned height = (static_cast<unsigned char>(head[offset + 5]) << 8) |
                                           static_cast<unsigned char>(head[offset + 6]);
                    const unsigned width = (static_cast<unsigned char>(head[offset + 7]) << 8) |
                                          static_cast<unsigned char>(head[offset + 8]);
                    fields["Image.Width"] = static_cast<long long>(width);
                    fields["Image.Height"] = static_cast<long long>(height);
                    break;
                }
                offset += 2 + length;
            }
        } else if (head.size() > 10 && head.compare(0, 6, "GIF87a", 6) == 0) {
            fields["Image.Format"] = "GIF";
            fields["Image.Width"] = static_cast<long long>(static_cast<unsigned char>(head[6]) |
                                                           (static_cast<unsigned char>(head[7]) << 8));
            fields["Image.Height"] = static_cast<long long>(static_cast<unsigned char>(head[8]) |
                                                            (static_cast<unsigned char>(head[9]) << 8));
        } else if (head.size() > 26 && head.compare(0, 2, "BM", 2) == 0) {
            fields["Image.Format"] = "BMP";
            fields["Image.Width"] = static_cast<long long>(static_cast<unsigned char>(head[18]) |
                                                           (static_cast<unsigned char>(head[19]) << 8) |
                                                           (static_cast<unsigned char>(head[20]) << 16) |
                                                           (static_cast<unsigned char>(head[21]) << 24));
            fields["Image.Height"] = static_cast<long long>(static_cast<unsigned char>(head[22]) |
                                                            (static_cast<unsigned char>(head[23]) << 8) |
                                                            (static_cast<unsigned char>(head[24]) << 16) |
                                                            (static_cast<unsigned char>(head[25]) << 24));
        } else if (head.size() > 16 && head.compare(0, 5, "%PDF-", 5) == 0) {
            fields["PDF.Version"] = head.substr(5, 3);
        } else if (head.size() > 12 && head.compare(0, 4, "\x1f\x8b\x08\x00", 4) == 0) {
            fields["Compression"] = "gzip";
        } else if (head.compare(0, 15, "SQLite format 3", 15) == 0) {
            fields["Database"] = "SQLite";
        }

        bundle.fields = std::move(fields);
        bundle.notes.emplace_back(
            "ExifTool is not installed; only the built-in metadata reader was used. EXIF, XMP and document "
            "properties were NOT extracted.");
        return bundle;
    }
};

} // namespace

std::unique_ptr<IMetadataProvider> createBuiltinMetadataProvider() {
    return std::make_unique<BuiltinMetadataProvider>();
}

} // namespace meowsec
