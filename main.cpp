#define FUSE_USE_VERSION 31
#define _FILE_OFFSET_BITS 64

#include <fuse3/fuse.h>
#include <iostream>
#include <string>
#include <cstring>
#include <cerrno>
#include <cctype>
#include <fcntl.h>
#include <unistd.h>
#include <cstdlib>
#include <vector>
#include <climits>
#include <algorithm>
#include "include/KMS.hpp"

// --- KUVIXFS YAPILARI ---
#define KVX_MAGIC     "KVXFS1"
#define KVX_MAX_FILES 256
#define KVX_DIR_SIZE  0xFFFFFFFFu
#define KVX_META_LBA  2048u
#define KVX_SECTOR_SZ 512u

enum class ActiveBackend {
    None,
    KuvixFS,
    FAT32
};

typedef struct {
    char     path[64];
    uint32_t start_lba;
    uint32_t size;
    uint8_t  used;
    uint16_t permissions;
    uint8_t  owner_uid;
} __attribute__((packed)) kvx_ent_t;

typedef struct {
    char      magic[8];
    uint32_t  file_count;
    uint32_t  next_free_lba;
    kvx_ent_t ent[KVX_MAX_FILES];
} __attribute__((packed)) kvx_meta_t;

// --- FAT32 YAPILARI ---
typedef struct {
    uint16_t byts_per_sec;
    uint8_t  sec_per_clus;
    uint16_t rsvd_sec_cnt;
    uint8_t  num_fats;
    uint32_t fat_sz32;
    uint32_t root_clus;
    uint32_t total_sectors;
    uint32_t first_data_sector;
    uint32_t total_clusters;
    uint32_t cluster_bytes;
    bool     valid;
} Fat32Volume;

typedef struct __attribute__((packed)) {
    uint8_t  name[11];
    uint8_t  attr;
    uint8_t  nt_res;
    uint8_t  crt_time_tenth;
    uint16_t crt_time;
    uint16_t crt_date;
    uint16_t lst_acc_date;
    uint16_t fst_clus_hi;
    uint16_t wrt_time;
    uint16_t wrt_date;
    uint16_t fst_clus_lo;
    uint32_t file_size;
} Fat32DirEntry;

struct FatNodeInfo {
    std::string full_path;
    std::string name;
    bool        is_dir;
    uint32_t    size;
    uint32_t    first_cluster;
    uint64_t    dir_sector_lba;
    uint32_t    dir_entry_offset;
};

struct PartitionEntry {
    int         index;
    uint8_t     mbr_type;
    uint32_t    start_lba;
    uint32_t    sector_count;
    bool        is_kvxfs;
    bool        is_fat_cand;
    std::string label;
};

static kvx_meta_t g_kvx_meta;
static Fat32Volume g_fat;
static ActiveBackend g_backend = ActiveBackend::None;
static KuvixFSMountSystem kms;
static std::string g_img_path = "";
static uint64_t g_part_start_lba = 0;
static bool g_debug = false;

#define DBG_LOG(expr) do { if (g_debug) { std::cerr << "[DBG] " << expr << std::endl; } } while(0)

static uint16_t rd_le16(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t* p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static off_t lba_to_offset(uint64_t lba, uint64_t byte_offset = 0) {
    return (off_t)((g_part_start_lba + lba) * (uint64_t)KVX_SECTOR_SZ + byte_offset);
}

static uint32_t kvx_default_first_data_lba() {
    uint32_t meta_sectors = (uint32_t)((sizeof(kvx_meta_t) + KVX_SECTOR_SZ - 1) / KVX_SECTOR_SZ);
    return KVX_META_LBA + meta_sectors;
}

static void kvx_normalize_next_free_lba() {
    uint32_t min_lba = kvx_default_first_data_lba();
    if (g_kvx_meta.next_free_lba < min_lba) {
        g_kvx_meta.next_free_lba = min_lba;
    }

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && g_kvx_meta.ent[i].size != KVX_DIR_SIZE) {
            uint32_t sectors = (g_kvx_meta.ent[i].size + KVX_SECTOR_SZ - 1) / KVX_SECTOR_SZ;
            if (sectors == 0) sectors = 1;
            uint32_t end_lba = g_kvx_meta.ent[i].start_lba + sectors;
            if (end_lba > g_kvx_meta.next_free_lba) {
                g_kvx_meta.next_free_lba = end_lba;
            }
        }
    }
}

static bool is_fat_mbr_type(uint8_t type) {
    return type == 0x0B || type == 0x0C || type == 0x0E ||
           type == 0x01 || type == 0x04 || type == 0x06 ||
           type == 0x1B || type == 0x1C;
}

static std::string classify_mbr_type(uint8_t type) {
    if (is_fat_mbr_type(type)) return "FAT32";
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%02X", (unsigned)type);
    return std::string(buf);
}

static bool has_kvxfs_magic_at_lba(FILE* f, uint64_t part_lba) {
    off_t meta_off = (off_t)((part_lba + (uint64_t)KVX_META_LBA) * (uint64_t)KVX_SECTOR_SZ);
    if (fseeko(f, meta_off, SEEK_SET) != 0) {
        return false;
    }
    char magic_buf[6] = {0};
    if (std::fread(magic_buf, 1, 6, f) != 6) {
        return false;
    }
    return (std::strncmp(magic_buf, KVX_MAGIC, 6) == 0);
}

static std::vector<PartitionEntry> scan_mbr_partitions(const std::string& img_path) {
    std::vector<PartitionEntry> parts;
    FILE* f = std::fopen(img_path.c_str(), "rb");
    if (!f) return parts;

    uint8_t mbr[KVX_SECTOR_SZ];
    if (std::fread(mbr, 1, KVX_SECTOR_SZ, f) != KVX_SECTOR_SZ) {
        std::fclose(f);
        return parts;
    }

    if (mbr[510] != 0x55 || mbr[511] != 0xAA) {
        std::fclose(f);
        return parts;
    }

    for (int p = 0; p < 4; p++) {
        uint32_t off = 0x1BEu + (uint32_t)p * 16u;
        uint8_t type = mbr[off + 4];
        uint32_t start_lba = rd_le32(&mbr[off + 8]);
        uint32_t sec_cnt = rd_le32(&mbr[off + 12]);

        if (type == 0 || start_lba == 0) continue;

        PartitionEntry entry;
        entry.index = p + 1;
        entry.mbr_type = type;
        entry.start_lba = start_lba;
        entry.sector_count = sec_cnt;
        entry.is_kvxfs = has_kvxfs_magic_at_lba(f, (uint64_t)start_lba);
        entry.is_fat_cand = is_fat_mbr_type(type);
        entry.label = entry.is_kvxfs ? "KVXFS" : classify_mbr_type(type);
        parts.push_back(entry);
    }

    std::fclose(f);
    return parts;
}

static bool select_partition_if_needed(const std::string& img_path,
                                     uint64_t& out_start_lba,
                                     bool& out_is_kvxfs,
                                     bool& out_is_fat) {
    out_start_lba = 0;
    out_is_kvxfs = false;
    out_is_fat = false;

    std::vector<PartitionEntry> parts = scan_mbr_partitions(img_path);
    if (parts.empty()) {
        return true;
    }

    std::cout << "[*] Disk bölüm tablosu bulundu:\n";
    for (size_t i = 0; i < parts.size(); i++) {
        const auto& pe = parts[i];
        double mib = ((double)pe.sector_count * (double)KVX_SECTOR_SZ) / (1024.0 * 1024.0);
        std::cout << "  " << (i + 1) << ") Bölüm p" << pe.index
                  << " -> " << pe.label
                  << " (LBA " << pe.start_lba << ", ~" << (uint64_t)mib << " MiB)\n";
    }

    if (!isatty(STDIN_FILENO)) {
        for (const auto& pe : parts) {
            if (pe.is_kvxfs) {
                out_start_lba = pe.start_lba;
                out_is_kvxfs = true;
                std::cout << "[*] Otomatik KVXFS bölümü seçildi: p" << pe.index
                          << " (LBA " << pe.start_lba << ")\n";
                return true;
            }
        }
        std::cerr << "[-] HATA: Etkileşimsiz modda KVXFS bölümü bulunamadı!\n";
        return false;
    }

    while (true) {
        std::cout << "Hangi alanı mount edeyim? [1-" << parts.size() << "]: " << std::flush;
        int choice = 0;
        if (!(std::cin >> choice)) {
            std::cerr << "[-] Hata: Geçersiz giriş.\n";
            return false;
        }
        if (choice >= 1 && (size_t)choice <= parts.size()) {
            const auto& chosen = parts[(size_t)choice - 1];
            if (chosen.is_kvxfs) {
                out_start_lba = chosen.start_lba;
                out_is_kvxfs = true;
                return true;
            }
            if (chosen.is_fat_cand) {
                out_start_lba = chosen.start_lba;
                out_is_fat = true;
                return true;
            }
            std::cout << "[!] Seçilen alan '" << chosen.label
                      << "' (LBA " << chosen.start_lba
                      << ") desteklenmeyen bir bölüm türü.\n";
            return false;
        }
        std::cout << "[!] Lütfen 1 ile " << parts.size() << " arasında bir numara girin.\n";
    }
}

// --- FAT32 YARDIMCILARI ---
static bool fat32_init_volume(const std::string& img_path, Fat32Volume& vol) {
    std::memset(&vol, 0, sizeof(vol));
    FILE* f = std::fopen(img_path.c_str(), "rb");
    if (!f) return false;

    uint8_t bpb[512];
    if (fseeko(f, lba_to_offset(0, 0), SEEK_SET) != 0 ||
        std::fread(bpb, 1, 512, f) != 512) {
        std::fclose(f);
        return false;
    }
    std::fclose(f);

    if (bpb[510] != 0x55 || bpb[511] != 0xAA) {
        return false;
    }

    vol.byts_per_sec = rd_le16(&bpb[11]);
    vol.sec_per_clus = bpb[13];
    vol.rsvd_sec_cnt = rd_le16(&bpb[14]);
    vol.num_fats     = bpb[16];
    uint16_t tot_sec16 = rd_le16(&bpb[19]);
    uint16_t fat_sz16  = rd_le16(&bpb[22]);
    uint32_t tot_sec32 = rd_le32(&bpb[32]);
    vol.fat_sz32     = rd_le32(&bpb[36]);
    vol.root_clus    = rd_le32(&bpb[44]);

    if (vol.fat_sz32 == 0) vol.fat_sz32 = fat_sz16;
    vol.total_sectors = (tot_sec16 != 0) ? tot_sec16 : tot_sec32;

    if (vol.byts_per_sec != 512 || vol.sec_per_clus == 0 ||
        vol.num_fats == 0 || vol.fat_sz32 == 0 || vol.root_clus < 2) {
        return false;
    }

    vol.first_data_sector = (uint32_t)vol.rsvd_sec_cnt + ((uint32_t)vol.num_fats * vol.fat_sz32);
    if (vol.total_sectors <= vol.first_data_sector) {
        return false;
    }

    uint32_t data_sectors = vol.total_sectors - vol.first_data_sector;
    vol.total_clusters = data_sectors / (uint32_t)vol.sec_per_clus;
    vol.cluster_bytes = (uint32_t)vol.sec_per_clus * (uint32_t)vol.byts_per_sec;
    vol.valid = (vol.total_clusters > 0);
    return vol.valid;
}

static uint64_t fat32_cluster_to_lba(const Fat32Volume& vol, uint32_t cluster) {
    return (uint64_t)vol.first_data_sector + ((uint64_t)(cluster - 2u) * (uint64_t)vol.sec_per_clus);
}

static bool fat32_read_fat_entry(FILE* f, const Fat32Volume& vol, uint32_t cluster, uint32_t& out_val) {
    off_t fat_off = lba_to_offset((uint64_t)vol.rsvd_sec_cnt, (uint64_t)cluster * 4u);
    uint8_t raw[4];
    if (fseeko(f, fat_off, SEEK_SET) != 0 || std::fread(raw, 1, 4, f) != 4) {
        return false;
    }
    out_val = rd_le32(raw) & 0x0FFFFFFFu;
    return true;
}

static bool fat32_write_fat_entry(FILE* f, const Fat32Volume& vol, uint32_t cluster, uint32_t val) {
    uint32_t masked = val & 0x0FFFFFFFu;
    uint8_t raw[4];
    wr_le32(raw, masked);

    for (uint8_t t = 0; t < vol.num_fats; t++) {
        uint64_t table_sec = (uint64_t)vol.rsvd_sec_cnt + ((uint64_t)t * (uint64_t)vol.fat_sz32);
        off_t fat_off = lba_to_offset(table_sec, (uint64_t)cluster * 4u);
        if (fseeko(f, fat_off, SEEK_SET) != 0 || std::fwrite(raw, 1, 4, f) != 4) {
            return false;
        }
    }
    std::fflush(f);
    fsync(fileno(f));
    return true;
}

static uint32_t fat32_alloc_cluster(FILE* f, const Fat32Volume& vol) {
    uint32_t max_c = vol.total_clusters + 2u;
    for (uint32_t c = 2u; c < max_c; c++) {
        uint32_t entry = 0;
        if (!fat32_read_fat_entry(f, vol, c, entry)) return 0;
        if (entry == 0u) {
            if (!fat32_write_fat_entry(f, vol, c, 0x0FFFFFFFu)) return 0;
            uint64_t lba = fat32_cluster_to_lba(vol, c);
            std::vector<uint8_t> zeros(vol.cluster_bytes, 0);
            if (fseeko(f, lba_to_offset(lba, 0), SEEK_SET) == 0) {
                std::fwrite(zeros.data(), 1, zeros.size(), f);
                std::fflush(f);
            }
            return c;
        }
    }
    return 0;
}

static std::string fat32_parse_83_name(const uint8_t raw[11]) {
    std::string base;
    for (int i = 0; i < 8; i++) {
        char c = (char)raw[i];
        if (c == ' ') break;
        base.push_back((char)std::tolower((unsigned char)c));
    }
    std::string ext;
    for (int i = 8; i < 11; i++) {
        char c = (char)raw[i];
        if (c == ' ') break;
        ext.push_back((char)std::tolower((unsigned char)c));
    }
    if (!ext.empty()) {
        return base + "." + ext;
    }
    return base;
}

static std::string fat32_make_83_name(const std::string& name) {
    std::string upper;
    for (char c : name) {
        if (c == ' ') continue;
        upper.push_back((char)std::toupper((unsigned char)c));
    }
    size_t dot = upper.find_last_of('.');
    std::string base = (dot == std::string::npos) ? upper : upper.substr(0, dot);
    std::string ext  = (dot == std::string::npos) ? "" : upper.substr(dot + 1);

    if (base.empty()) base = "FILE";
    if (base.size() > 8) base = base.substr(0, 8);
    if (ext.size() > 3)  ext  = ext.substr(0, 3);

    std::string out(11, ' ');
    for (size_t i = 0; i < base.size(); i++) out[i] = base[i];
    for (size_t i = 0; i < ext.size(); i++)  out[8 + i] = ext[i];
    return out;
}

static std::string fat32_build_lfn_string(const std::vector<const uint8_t*>& lfn_slots) {
    std::string res;
    for (auto it = lfn_slots.rbegin(); it != lfn_slots.rend(); ++it) {
        const uint8_t* s = *it;
        const int offsets[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
        for (int idx = 0; idx < 13; idx++) {
            uint16_t ch = rd_le16(&s[offsets[idx]]);
            if (ch == 0x0000u || ch == 0xFFFFu) break;
            if (ch < 0x80u) {
                res.push_back((char)std::tolower((unsigned char)ch));
            }
        }
    }
    return res;
}

static std::string normalize_vfs_path(const char* p) {
    std::string s(p ? p : "/");
    while (s.size() > 1 && s.back() == '/') {
        s.pop_back();
    }
    if (s.empty()) s = "/";
    return s;
}

static std::vector<std::string> split_path_parts(const std::string& norm_path) {
    std::vector<std::string> parts;
    size_t pos = 0;
    while (pos < norm_path.size()) {
        while (pos < norm_path.size() && norm_path[pos] == '/') pos++;
        if (pos >= norm_path.size()) break;
        size_t next = norm_path.find('/', pos);
        if (next == std::string::npos) {
            parts.push_back(norm_path.substr(pos));
            break;
        }
        parts.push_back(norm_path.substr(pos, next - pos));
        pos = next + 1;
    }
    return parts;
}

static std::vector<FatNodeInfo> fat32_list_cluster_dir(FILE* f, const Fat32Volume& vol,
                                                       uint32_t dir_cluster,
                                                       const std::string& dir_prefix) {
    std::vector<FatNodeInfo> items;
    uint32_t cur = dir_cluster;
    std::vector<uint8_t> clus_buf(vol.cluster_bytes);
    std::vector<const uint8_t*> lfn_slots;
    int hops = 0;

    while (cur >= 2u && cur < 0x0FFFFFF8u && hops < 4096) {
        hops++;
        uint64_t lba = fat32_cluster_to_lba(vol, cur);
        if (fseeko(f, lba_to_offset(lba, 0), SEEK_SET) != 0 ||
            std::fread(clus_buf.data(), 1, vol.cluster_bytes, f) != vol.cluster_bytes) {
            break;
        }

        for (uint32_t off = 0; off + 32u <= vol.cluster_bytes; off += 32u) {
            const uint8_t* raw = &clus_buf[off];
            uint8_t first_byte = raw[0];
            if (first_byte == 0x00u) {
                return items;
            }
            if (first_byte == 0xE5u) {
                lfn_slots.clear();
                continue;
            }

            uint8_t attr = raw[11];
            if ((attr & 0x0Fu) == 0x0Fu) {
                lfn_slots.push_back(raw);
                continue;
            }

            const Fat32DirEntry* de = reinterpret_cast<const Fat32DirEntry*>(raw);
            std::string entry_name = !lfn_slots.empty() ? fat32_build_lfn_string(lfn_slots)
                                                      : fat32_parse_83_name(de->name);
            lfn_slots.clear();

            if (entry_name == "." || entry_name == ".." || entry_name.empty()) {
                continue;
            }

            bool is_dir = (attr & 0x10u) != 0;
            uint32_t fst_clus = ((uint32_t)de->fst_clus_hi << 16) | (uint32_t)de->fst_clus_lo;

            FatNodeInfo info;
            info.name = entry_name;
            info.full_path = (dir_prefix == "/") ? ("/" + entry_name) : (dir_prefix + "/" + entry_name);
            info.is_dir = is_dir;
            info.size = de->file_size;
            info.first_cluster = fst_clus;
            info.dir_sector_lba = lba + (off / vol.byts_per_sec);
            info.dir_entry_offset = off % vol.byts_per_sec;
            items.push_back(info);
        }

        uint32_t next_c = 0;
        if (!fat32_read_fat_entry(f, vol, cur, next_c)) break;
        cur = next_c;
    }

    return items;
}

static bool fat32_lookup_path(const char* raw_path, FatNodeInfo& out_node, bool& out_is_root) {
    out_is_root = false;
    std::string norm = normalize_vfs_path(raw_path);
    if (norm == "/") {
        out_is_root = true;
        out_node.full_path = "/";
        out_node.name = "/";
        out_node.is_dir = true;
        out_node.size = 0;
        out_node.first_cluster = g_fat.root_clus;
        return true;
    }

    FILE* f = std::fopen(g_img_path.c_str(), "rb");
    if (!f) return false;

    std::vector<std::string> parts = split_path_parts(norm);
    uint32_t cur_cluster = g_fat.root_clus;
    std::string cur_prefix = "/";

    for (size_t idx = 0; idx < parts.size(); idx++) {
        std::string target = parts[idx];
        std::string target_low;
        for (char c : target) target_low.push_back((char)std::tolower((unsigned char)c));

        std::vector<FatNodeInfo> entries = fat32_list_cluster_dir(f, g_fat, cur_cluster, cur_prefix);
        bool found = false;
        for (const auto& e : entries) {
            std::string e_low;
            for (char c : e.name) e_low.push_back((char)std::tolower((unsigned char)c));
            if (e_low == target_low) {
                if (idx + 1 == parts.size()) {
                    out_node = e;
                    std::fclose(f);
                    return true;
                }
                if (!e.is_dir || e.first_cluster < 2u) {
                    std::fclose(f);
                    return false;
                }
                cur_cluster = e.first_cluster;
                cur_prefix = e.full_path;
                found = true;
                break;
            }
        }
        if (!found) {
            std::fclose(f);
            return false;
        }
    }

    std::fclose(f);
    return false;
}

// --- KUVIXFS İŞLEMLERİ ---
static bool load_meta() {
    FILE* f = std::fopen(g_img_path.c_str(), "rb");
    if (!f) return false;

    if (fseeko(f, lba_to_offset(KVX_META_LBA, 0), SEEK_SET) != 0) {
        std::fclose(f);
        return false;
    }

    if (std::fread(&g_kvx_meta, sizeof(kvx_meta_t), 1, f) != 1) {
        std::fclose(f);
        return false;
    }
    std::fclose(f);

    std::cout << "[DEBUG] Okunan KuvixFS Magic: " << std::string(g_kvx_meta.magic, 6)
              << " (Part LBA: " << g_part_start_lba << ")" << std::endl;
    if (std::strncmp(g_kvx_meta.magic, KVX_MAGIC, 6) != 0) {
        return false;
    }

    kvx_normalize_next_free_lba();
    return true;
}

static void save_meta() {
    FILE* f = std::fopen(g_img_path.c_str(), "r+b");
    if (!f) {
        std::cerr << "[-] save_meta: imaj acilamadi (" << g_img_path << ")" << std::endl;
        return;
    }

    if (fseeko(f, lba_to_offset(KVX_META_LBA, 0), SEEK_SET) == 0) {
        std::fwrite(&g_kvx_meta, sizeof(kvx_meta_t), 1, f);
        std::fflush(f);
        fsync(fileno(f));
    }
    std::fclose(f);
}

static int format_kuvixfs(const std::string& img_path) {
    FILE* f = std::fopen(img_path.c_str(), "r+b");
    if (!f) {
        std::cerr << "[-] Hata: Imaj dosyasi acilamadi: " << img_path << std::endl;
        return 1;
    }

    kvx_meta_t fresh_meta;
    std::memset(&fresh_meta, 0, sizeof(kvx_meta_t));
    std::memcpy(fresh_meta.magic, KVX_MAGIC, 6);
    fresh_meta.file_count = 0;
    fresh_meta.next_free_lba = kvx_default_first_data_lba();

    if (fseeko(f, lba_to_offset(KVX_META_LBA, 0), SEEK_SET) != 0) {
        std::cerr << "[-] Hata: Metadata ofsetine gidilemedi (imaj cok kucuk olabilir)." << std::endl;
        std::fclose(f);
        return 1;
    }

    if (std::fwrite(&fresh_meta, sizeof(kvx_meta_t), 1, f) != 1) {
        std::cerr << "[-] Hata: KuvixFS metadata yazilamadi." << std::endl;
        std::fclose(f);
        return 1;
    }

    std::fflush(f);
    fsync(fileno(f));
    std::fclose(f);

    std::cout << "[+] KuvixFS formatlandi: " << img_path
              << " (Part LBA: " << g_part_start_lba
              << ", Ilk veri LBA: " << fresh_meta.next_free_lba << ")" << std::endl;
    return 0;
}

// --- FUSE CALLBACKS ---
static int kms_fuse_getattr(const char* path, struct stat* stbuf, struct fuse_file_info* fi) {
    (void)fi;
    std::memset(stbuf, 0, sizeof(struct stat));

    if (g_backend == ActiveBackend::FAT32) {
        FatNodeInfo node;
        bool is_root = false;
        if (!fat32_lookup_path(path, node, is_root)) {
            return -ENOENT;
        }
        stbuf->st_uid = 0;
        stbuf->st_gid = 0;
        if (is_root || node.is_dir) {
            stbuf->st_mode = S_IFDIR | 0777;
            stbuf->st_nlink = 2;
        } else {
            stbuf->st_mode = S_IFREG | 0666;
            stbuf->st_nlink = 1;
            stbuf->st_size = node.size;
        }
        return 0;
    }

    if (std::strcmp(path, "/") == 0) {
        stbuf->st_mode = S_IFDIR | 0777;
        stbuf->st_uid = 0;
        stbuf->st_gid = 0;
        stbuf->st_nlink = 2;
        return 0;
    }

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            stbuf->st_uid = g_kvx_meta.ent[i].owner_uid;
            stbuf->st_gid = 0;

            if (g_kvx_meta.ent[i].size == KVX_DIR_SIZE) {
                stbuf->st_mode = S_IFDIR | 0777;
                stbuf->st_nlink = 2;
            } else {
                stbuf->st_mode = S_IFREG | g_kvx_meta.ent[i].permissions;
                stbuf->st_nlink = 1;
                stbuf->st_size = g_kvx_meta.ent[i].size;
            }
            return 0;
        }
    }
    return -ENOENT;
}

static int fat32_create_entry_in_dir(const char* raw_path, bool is_dir) {
    std::string norm = normalize_vfs_path(raw_path);
    std::vector<std::string> parts = split_path_parts(norm);
    if (parts.empty()) return -EINVAL;

    std::string target_name = parts.back();
    std::string parent_path = "/";
    if (parts.size() > 1) {
        parent_path.clear();
        for (size_t i = 0; i + 1 < parts.size(); i++) {
            parent_path += "/" + parts[i];
        }
    }

    FatNodeInfo parent_node;
    bool is_root = false;
    if (!fat32_lookup_path(parent_path.c_str(), parent_node, is_root)) {
        return -ENOENT;
    }
    if (!is_root && !parent_node.is_dir) {
        return -ENOTDIR;
    }

    FILE* f = std::fopen(g_img_path.c_str(), "r+b");
    if (!f) return -EIO;

    std::vector<FatNodeInfo> existing = fat32_list_cluster_dir(f, g_fat, parent_node.first_cluster, parent_path);
    std::string t_low;
    for (char c : target_name) t_low.push_back((char)std::tolower((unsigned char)c));
    for (const auto& e : existing) {
        std::string e_low;
        for (char c : e.name) e_low.push_back((char)std::tolower((unsigned char)c));
        if (e_low == t_low) {
            std::fclose(f);
            return -EEXIST;
        }
    }

    uint32_t new_clus = 0;
    if (is_dir) {
        new_clus = fat32_alloc_cluster(f, g_fat);
        if (new_clus < 2u) {
            std::fclose(f);
            return -ENOSPC;
        }
        uint64_t d_lba = fat32_cluster_to_lba(g_fat, new_clus);
        Fat32DirEntry dot_ent, dotdot_ent;
        std::memset(&dot_ent, 0, sizeof(dot_ent));
        std::memset(&dotdot_ent, 0, sizeof(dotdot_ent));
        std::memcpy(dot_ent.name, ".          ", 11);
        dot_ent.attr = 0x10u;
        dot_ent.fst_clus_hi = (uint16_t)(new_clus >> 16);
        dot_ent.fst_clus_lo = (uint16_t)(new_clus & 0xFFFFu);

        uint32_t p_clus = is_root ? 0u : parent_node.first_cluster;
        std::memcpy(dotdot_ent.name, "..         ", 11);
        dotdot_ent.attr = 0x10u;
        dotdot_ent.fst_clus_hi = (uint16_t)(p_clus >> 16);
        dotdot_ent.fst_clus_lo = (uint16_t)(p_clus & 0xFFFFu);

        if (fseeko(f, lba_to_offset(d_lba, 0), SEEK_SET) == 0) {
            std::fwrite(&dot_ent, 1, sizeof(dot_ent), f);
            std::fwrite(&dotdot_ent, 1, sizeof(dotdot_ent), f);
            std::fflush(f);
        }
    }

    std::string short_83 = fat32_make_83_name(target_name);
    uint32_t cur = parent_node.first_cluster;
    std::vector<uint8_t> clus_buf(g_fat.cluster_bytes);
    int hops = 0;

    while (cur >= 2u && cur < 0x0FFFFFF8u && hops < 4096) {
        hops++;
        uint64_t lba = fat32_cluster_to_lba(g_fat, cur);
        if (fseeko(f, lba_to_offset(lba, 0), SEEK_SET) != 0 ||
            std::fread(clus_buf.data(), 1, g_fat.cluster_bytes, f) != g_fat.cluster_bytes) {
            break;
        }

        for (uint32_t off = 0; off + 32u <= g_fat.cluster_bytes; off += 32u) {
            uint8_t fb = clus_buf[off];
            if (fb == 0x00u || fb == 0xE5u) {
                Fat32DirEntry de;
                std::memset(&de, 0, sizeof(de));
                std::memcpy(de.name, short_83.data(), 11);
                de.attr = is_dir ? 0x10u : 0x20u;
                de.fst_clus_hi = (uint16_t)(new_clus >> 16);
                de.fst_clus_lo = (uint16_t)(new_clus & 0xFFFFu);
                de.file_size = 0;

                off_t slot_off = lba_to_offset(lba, off);
                if (fseeko(f, slot_off, SEEK_SET) == 0 &&
                    std::fwrite(&de, 1, sizeof(de), f) == sizeof(de)) {
                    std::fflush(f);
                    fsync(fileno(f));
                    std::fclose(f);
                    return 0;
                }
                std::fclose(f);
                return -EIO;
            }
        }

        uint32_t next_c = 0;
        if (!fat32_read_fat_entry(f, g_fat, cur, next_c)) break;
        if (next_c >= 0x0FFFFFF8u) {
            uint32_t ext_c = fat32_alloc_cluster(f, g_fat);
            if (ext_c < 2u || !fat32_write_fat_entry(f, g_fat, cur, ext_c)) {
                break;
            }
            cur = ext_c;
        } else {
            cur = next_c;
        }
    }

    std::fclose(f);
    return -ENOSPC;
}

static int kms_fuse_mkdir(const char* path, mode_t mode) {
    (void)mode;
    if (g_backend == ActiveBackend::FAT32) {
        return fat32_create_entry_in_dir(path, true);
    }
    if (!path || std::strlen(path) >= 64) return -ENAMETOOLONG;

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (!g_kvx_meta.ent[i].used) {
            std::strncpy(g_kvx_meta.ent[i].path, path, 63);
            g_kvx_meta.ent[i].path[63] = '\0';
            g_kvx_meta.ent[i].size = KVX_DIR_SIZE;
            g_kvx_meta.ent[i].start_lba = 0;
            g_kvx_meta.ent[i].permissions = 0777;
            g_kvx_meta.ent[i].owner_uid = 0;
            g_kvx_meta.ent[i].used = 1;
            g_kvx_meta.file_count++;
            save_meta();
            return 0;
        }
    }
    return -ENOSPC;
}

static int kms_fuse_rename(const char* from, const char* to, unsigned int flags) {
    (void)flags;
    if (g_backend == ActiveBackend::FAT32) {
        return -ENOTSUP;
    }
    if (!to || std::strlen(to) >= 64) return -ENAMETOOLONG;

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, from) == 0) {
            std::strncpy(g_kvx_meta.ent[i].path, to, 63);
            g_kvx_meta.ent[i].path[63] = '\0';
            save_meta();
            return 0;
        }
    }
    return -ENOENT;
}

static int kms_fuse_truncate(const char* path, off_t size, struct fuse_file_info* fi) {
    (void)fi;
    if (size < 0) return -EINVAL;

    if (g_backend == ActiveBackend::FAT32) {
        FatNodeInfo node;
        bool is_root = false;
        if (!fat32_lookup_path(path, node, is_root)) return -ENOENT;
        if (is_root || node.is_dir) return -EISDIR;

        FILE* f = std::fopen(g_img_path.c_str(), "r+b");
        if (!f) return -EIO;

        if (size == 0 && node.first_cluster >= 2u) {
            uint32_t cur = node.first_cluster;
            while (cur >= 2u && cur < 0x0FFFFFF8u) {
                uint32_t nxt = 0;
                fat32_read_fat_entry(f, g_fat, cur, nxt);
                fat32_write_fat_entry(f, g_fat, cur, 0u);
                cur = nxt;
            }
        }

        Fat32DirEntry de;
        off_t entry_off = lba_to_offset(node.dir_sector_lba, node.dir_entry_offset);
        if (fseeko(f, entry_off, SEEK_SET) != 0 || std::fread(&de, 1, sizeof(de), f) != sizeof(de)) {
            std::fclose(f);
            return -EIO;
        }
        if (size == 0) {
            de.fst_clus_hi = 0;
            de.fst_clus_lo = 0;
        }
        de.file_size = (uint32_t)size;
        if (fseeko(f, entry_off, SEEK_SET) != 0 || std::fwrite(&de, 1, sizeof(de), f) != sizeof(de)) {
            std::fclose(f);
            return -EIO;
        }
        std::fflush(f);
        fsync(fileno(f));
        std::fclose(f);
        return 0;
    }

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            if (g_kvx_meta.ent[i].size == KVX_DIR_SIZE) return -EISDIR;

            g_kvx_meta.ent[i].size = (uint32_t)size;
            if (size == 0 && g_kvx_meta.ent[i].start_lba > 0) {
                FILE* f = std::fopen(g_img_path.c_str(), "r+b");
                if (f) {
                    if (fseeko(f, lba_to_offset(g_kvx_meta.ent[i].start_lba, 0), SEEK_SET) == 0) {
                        char zero_buf[KVX_SECTOR_SZ] = {0};
                        std::fwrite(zero_buf, 1, KVX_SECTOR_SZ, f);
                        std::fflush(f);
                        fsync(fileno(f));
                    }
                    std::fclose(f);
                }
            }
            save_meta();
            return 0;
        }
    }
    return -ENOENT;
}

static int kms_fuse_unlink(const char* path) {
    if (g_backend == ActiveBackend::FAT32) {
        FatNodeInfo node;
        bool is_root = false;
        if (!fat32_lookup_path(path, node, is_root)) return -ENOENT;
        if (is_root || node.is_dir) return -EISDIR;

        FILE* f = std::fopen(g_img_path.c_str(), "r+b");
        if (!f) return -EIO;

        uint32_t cur = node.first_cluster;
        while (cur >= 2u && cur < 0x0FFFFFF8u) {
            uint32_t nxt = 0;
            fat32_read_fat_entry(f, g_fat, cur, nxt);
            fat32_write_fat_entry(f, g_fat, cur, 0u);
            cur = nxt;
        }

        uint8_t del_mark = 0xE5u;
        off_t entry_off = lba_to_offset(node.dir_sector_lba, node.dir_entry_offset);
        if (fseeko(f, entry_off, SEEK_SET) == 0) {
            std::fwrite(&del_mark, 1, 1, f);
            std::fflush(f);
            fsync(fileno(f));
        }
        std::fclose(f);
        return 0;
    }

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            if (g_kvx_meta.ent[i].size == KVX_DIR_SIZE) return -EISDIR;

            if (g_kvx_meta.ent[i].start_lba > 0) {
                FILE* f = std::fopen(g_img_path.c_str(), "r+b");
                if (f) {
                    uint32_t sectors_used = (g_kvx_meta.ent[i].size + KVX_SECTOR_SZ - 1) / KVX_SECTOR_SZ;
                    if (fseeko(f, lba_to_offset(g_kvx_meta.ent[i].start_lba, 0), SEEK_SET) == 0) {
                        char zero_buf[KVX_SECTOR_SZ] = {0};
                        for (uint32_t s = 0; s < sectors_used; s++) {
                            std::fwrite(zero_buf, 1, KVX_SECTOR_SZ, f);
                        }
                        std::fflush(f);
                        fsync(fileno(f));
                    }
                    std::fclose(f);
                }
            }

            g_kvx_meta.ent[i].used = 0;
            g_kvx_meta.ent[i].size = 0;
            g_kvx_meta.ent[i].start_lba = 0;
            std::memset(g_kvx_meta.ent[i].path, 0, sizeof(g_kvx_meta.ent[i].path));

            if (g_kvx_meta.file_count > 0) {
                g_kvx_meta.file_count--;
            }

            kvx_normalize_next_free_lba();
            save_meta();
            return 0;
        }
    }
    return -ENOENT;
}

static int kms_fuse_rmdir(const char* path) {
    if (g_backend == ActiveBackend::FAT32) {
        FatNodeInfo node;
        bool is_root = false;
        if (!fat32_lookup_path(path, node, is_root)) return -ENOENT;
        if (is_root) return -EBUSY;
        if (!node.is_dir) return -ENOTDIR;

        FILE* f = std::fopen(g_img_path.c_str(), "r+b");
        if (!f) return -EIO;

        std::vector<FatNodeInfo> children = fat32_list_cluster_dir(f, g_fat, node.first_cluster, node.full_path);
        if (!children.empty()) {
            std::fclose(f);
            return -ENOTEMPTY;
        }

        uint32_t cur = node.first_cluster;
        while (cur >= 2u && cur < 0x0FFFFFF8u) {
            uint32_t nxt = 0;
            fat32_read_fat_entry(f, g_fat, cur, nxt);
            fat32_write_fat_entry(f, g_fat, cur, 0u);
            cur = nxt;
        }

        uint8_t del_mark = 0xE5u;
        off_t entry_off = lba_to_offset(node.dir_sector_lba, node.dir_entry_offset);
        if (fseeko(f, entry_off, SEEK_SET) == 0) {
            std::fwrite(&del_mark, 1, 1, f);
            std::fflush(f);
            fsync(fileno(f));
        }
        std::fclose(f);
        return 0;
    }

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            if (g_kvx_meta.ent[i].size != KVX_DIR_SIZE) {
                return -ENOTDIR;
            }

            std::string prefix(path);
            if (prefix.back() != '/') prefix += '/';
            for (int j = 0; j < KVX_MAX_FILES; j++) {
                if (j != i && g_kvx_meta.ent[j].used) {
                    std::string child(g_kvx_meta.ent[j].path);
                    if (child.rfind(prefix, 0) == 0) {
                        return -ENOTEMPTY;
                    }
                }
            }

            g_kvx_meta.ent[i].used = 0;
            g_kvx_meta.ent[i].size = 0;
            g_kvx_meta.ent[i].start_lba = 0;
            std::memset(g_kvx_meta.ent[i].path, 0, sizeof(g_kvx_meta.ent[i].path));

            if (g_kvx_meta.file_count > 0) {
                g_kvx_meta.file_count--;
            }

            save_meta();
            return 0;
        }
    }
    return -ENOENT;
}

static int kms_fuse_readdir(const char* path, void* buf, fuse_fill_dir_t filler,
                            off_t offset, struct fuse_file_info* fi, enum fuse_readdir_flags flags) {
    (void)offset; (void)fi; (void)flags;

    filler(buf, ".", NULL, 0, (fuse_fill_dir_flags)0);
    filler(buf, "..", NULL, 0, (fuse_fill_dir_flags)0);

    if (g_backend == ActiveBackend::FAT32) {
        FatNodeInfo node;
        bool is_root = false;
        if (!fat32_lookup_path(path, node, is_root)) {
            return -ENOENT;
        }
        if (!is_root && !node.is_dir) {
            return -ENOTDIR;
        }
        FILE* f = std::fopen(g_img_path.c_str(), "rb");
        if (!f) return -EIO;

        std::string prefix = normalize_vfs_path(path);
        std::vector<FatNodeInfo> entries = fat32_list_cluster_dir(f, g_fat, node.first_cluster, prefix);
        std::fclose(f);

        for (const auto& e : entries) {
            filler(buf, e.name.c_str(), NULL, 0, (fuse_fill_dir_flags)0);
        }
        return 0;
    }

    std::string current_dir(path);
    if (current_dir.back() != '/') {
        current_dir += '/';
    }

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used) {
            std::string file_path(g_kvx_meta.ent[i].path);

            if (current_dir == "/" && file_path != "/" && file_path.find('/', 1) == std::string::npos) {
                filler(buf, file_path.c_str() + 1, NULL, 0, (fuse_fill_dir_flags)0);
                continue;
            }

            if (file_path.rfind(current_dir, 0) == 0 && file_path != current_dir) {
                std::string sub_name = file_path.substr(current_dir.length());
                if (sub_name.find('/') == std::string::npos && !sub_name.empty()) {
                    filler(buf, sub_name.c_str(), NULL, 0, (fuse_fill_dir_flags)0);
                }
            }
        }
    }
    return 0;
}

static int kms_fuse_create(const char* path, mode_t mode, struct fuse_file_info* fi) {
    (void)mode; (void)fi;
    if (g_backend == ActiveBackend::FAT32) {
        return fat32_create_entry_in_dir(path, false);
    }
    if (!path || std::strlen(path) >= 64) return -ENAMETOOLONG;

    kvx_normalize_next_free_lba();

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (!g_kvx_meta.ent[i].used) {
            std::strncpy(g_kvx_meta.ent[i].path, path, 63);
            g_kvx_meta.ent[i].path[63] = '\0';
            g_kvx_meta.ent[i].size = 0;
            g_kvx_meta.ent[i].start_lba = g_kvx_meta.next_free_lba;
            g_kvx_meta.ent[i].used = 1;

            if (std::strcmp(path, "/etc/passwd") == 0) {
                g_kvx_meta.ent[i].owner_uid = 0;
                g_kvx_meta.ent[i].permissions = 0644;
            } else {
                g_kvx_meta.ent[i].owner_uid = 1000;
                g_kvx_meta.ent[i].permissions = 0666;
            }

            g_kvx_meta.next_free_lba += 1;
            g_kvx_meta.file_count++;
            save_meta();
            return 0;
        }
    }
    return -ENOSPC;
}

static int kms_fuse_open(const char* path, struct fuse_file_info* fi) {
    (void)fi;
    if (g_backend == ActiveBackend::FAT32) {
        FatNodeInfo node;
        bool is_root = false;
        if (!fat32_lookup_path(path, node, is_root)) return -ENOENT;
        if (is_root || node.is_dir) return -EISDIR;
        return 0;
    }

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            return 0;
        }
    }
    return -ENOENT;
}

static int kms_fuse_read(const char* path, char* buf, size_t size, off_t offset,
                         struct fuse_file_info* fi) {
    (void)fi;
    if (offset < 0) return -EINVAL;

    if (g_backend == ActiveBackend::FAT32) {
        FatNodeInfo node;
        bool is_root = false;
        if (!fat32_lookup_path(path, node, is_root)) return -ENOENT;
        if (is_root || node.is_dir) return -EISDIR;
        if ((uint64_t)offset >= node.size || size == 0) return 0;

        uint64_t avail = (uint64_t)node.size - (uint64_t)offset;
        size_t to_read = ((uint64_t)size > avail) ? (size_t)avail : size;

        FILE* f = std::fopen(g_img_path.c_str(), "rb");
        if (!f) return -EIO;

        uint32_t cur = node.first_cluster;
        uint32_t skip_clusters = (uint32_t)((uint64_t)offset / g_fat.cluster_bytes);
        uint32_t clus_off = (uint32_t)((uint64_t)offset % g_fat.cluster_bytes);

        for (uint32_t s = 0; s < skip_clusters && cur >= 2u && cur < 0x0FFFFFF8u; s++) {
            uint32_t nxt = 0;
            if (!fat32_read_fat_entry(f, g_fat, cur, nxt)) {
                std::fclose(f);
                return -EIO;
            }
            cur = nxt;
        }

        size_t done = 0;
        while (done < to_read && cur >= 2u && cur < 0x0FFFFFF8u) {
            uint64_t lba = fat32_cluster_to_lba(g_fat, cur);
            size_t chunk = g_fat.cluster_bytes - clus_off;
            if (chunk > (to_read - done)) chunk = to_read - done;

            if (fseeko(f, lba_to_offset(lba, clus_off), SEEK_SET) != 0 ||
                std::fread(buf + done, 1, chunk, f) != chunk) {
                std::fclose(f);
                return -EIO;
            }

            done += chunk;
            clus_off = 0;
            if (done < to_read) {
                uint32_t nxt = 0;
                if (!fat32_read_fat_entry(f, g_fat, cur, nxt)) {
                    std::fclose(f);
                    return -EIO;
                }
                cur = nxt;
            }
        }

        std::fclose(f);
        return (int)done;
    }

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            if (g_kvx_meta.ent[i].size == KVX_DIR_SIZE) return -EISDIR;
            if ((uint64_t)offset >= g_kvx_meta.ent[i].size) return 0;

            uint64_t avail = (uint64_t)g_kvx_meta.ent[i].size - (uint64_t)offset;
            if ((uint64_t)size > avail) {
                size = (size_t)avail;
            }

            off_t file_pos = lba_to_offset(g_kvx_meta.ent[i].start_lba, (uint64_t)offset);
            DBG_LOG("read -> path=" << path
                    << " lba=" << g_kvx_meta.ent[i].start_lba
                    << " size=" << g_kvx_meta.ent[i].size
                    << " req=" << size
                    << " pos=" << file_pos);

            FILE* f = std::fopen(g_img_path.c_str(), "rb");
            if (!f) {
                std::cerr << "[DEBUG READ] fopen failed: " << std::strerror(errno) << std::endl;
                return -EIO;
            }

            if (fseeko(f, file_pos, SEEK_SET) != 0) {
                std::cerr << "[DEBUG READ] fseeko failed: " << std::strerror(errno) << std::endl;
                std::fclose(f);
                return -EIO;
            }

            size_t bytes_read = std::fread(buf, 1, size, f);
            if (std::ferror(f)) {
                std::cerr << "[DEBUG READ] fread error: " << std::strerror(errno) << std::endl;
                std::fclose(f);
                return -EIO;
            }

            std::fclose(f);
            return (int)bytes_read;
        }
    }
    return -ENOENT;
}

static int kms_fuse_write(const char* path, const char* buf, size_t size, off_t offset,
                          struct fuse_file_info* fi) {
    (void)fi;
    if (offset < 0) return -EINVAL;

    if (g_backend == ActiveBackend::FAT32) {
        FatNodeInfo node;
        bool is_root = false;
        if (!fat32_lookup_path(path, node, is_root)) return -ENOENT;
        if (is_root || node.is_dir) return -EISDIR;
        if (size == 0) return 0;

        FILE* f = std::fopen(g_img_path.c_str(), "r+b");
        if (!f) return -EIO;

        uint32_t cur = node.first_cluster;
        if (cur < 2u) {
            cur = fat32_alloc_cluster(f, g_fat);
            if (cur < 2u) {
                std::fclose(f);
                return -ENOSPC;
            }
            node.first_cluster = cur;
        }

        uint32_t skip_clusters = (uint32_t)((uint64_t)offset / g_fat.cluster_bytes);
        uint32_t clus_off = (uint32_t)((uint64_t)offset % g_fat.cluster_bytes);

        for (uint32_t s = 0; s < skip_clusters; s++) {
            uint32_t nxt = 0;
            if (!fat32_read_fat_entry(f, g_fat, cur, nxt)) {
                std::fclose(f);
                return -EIO;
            }
            if (nxt < 2u || nxt >= 0x0FFFFFF8u) {
                nxt = fat32_alloc_cluster(f, g_fat);
                if (nxt < 2u || !fat32_write_fat_entry(f, g_fat, cur, nxt)) {
                    std::fclose(f);
                    return -ENOSPC;
                }
            }
            cur = nxt;
        }

        size_t done = 0;
        while (done < size) {
            uint64_t lba = fat32_cluster_to_lba(g_fat, cur);
            size_t chunk = g_fat.cluster_bytes - clus_off;
            if (chunk > (size - done)) chunk = size - done;

            if (fseeko(f, lba_to_offset(lba, clus_off), SEEK_SET) != 0 ||
                std::fwrite(buf + done, 1, chunk, f) != chunk) {
                std::fclose(f);
                return -EIO;
            }

            done += chunk;
            clus_off = 0;
            if (done < size) {
                uint32_t nxt = 0;
                if (!fat32_read_fat_entry(f, g_fat, cur, nxt)) {
                    std::fclose(f);
                    return -EIO;
                }
                if (nxt < 2u || nxt >= 0x0FFFFFF8u) {
                    nxt = fat32_alloc_cluster(f, g_fat);
                    if (nxt < 2u || !fat32_write_fat_entry(f, g_fat, cur, nxt)) {
                        std::fclose(f);
                        return -ENOSPC;
                    }
                }
                cur = nxt;
            }
        }

        Fat32DirEntry de;
        off_t entry_off = lba_to_offset(node.dir_sector_lba, node.dir_entry_offset);
        if (fseeko(f, entry_off, SEEK_SET) == 0 && std::fread(&de, 1, sizeof(de), f) == sizeof(de)) {
            de.fst_clus_hi = (uint16_t)(node.first_cluster >> 16);
            de.fst_clus_lo = (uint16_t)(node.first_cluster & 0xFFFFu);
            uint32_t end_pos = (uint32_t)((uint64_t)offset + done);
            if (end_pos > de.file_size) {
                de.file_size = end_pos;
            }
            if (fseeko(f, entry_off, SEEK_SET) == 0) {
                std::fwrite(&de, 1, sizeof(de), f);
            }
        }

        std::fflush(f);
        fsync(fileno(f));
        std::fclose(f);
        return (int)done;
    }

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            if (g_kvx_meta.ent[i].size == KVX_DIR_SIZE) return -EISDIR;

            FILE* f = std::fopen(g_img_path.c_str(), "r+b");
            if (!f) {
                std::cerr << "[-] write fopen failed: " << std::strerror(errno) << std::endl;
                return -EIO;
            }

            if (fseeko(f, 0, SEEK_END) != 0) {
                std::cerr << "[-] write fseeko END failed: " << std::strerror(errno) << std::endl;
                std::fclose(f);
                return -EIO;
            }
            off_t img_size = ftello(f);

            off_t file_pos = lba_to_offset(g_kvx_meta.ent[i].start_lba, (uint64_t)offset);
            DBG_LOG("write -> path=" << path
                    << " lba=" << g_kvx_meta.ent[i].start_lba
                    << " pos=" << file_pos
                    << " size=" << size
                    << " offset=" << offset
                    << " img_size=" << img_size);

            if (img_size < 0 || file_pos + (off_t)size > img_size) {
                std::cerr << "[-] write out of bounds: pos=" << file_pos
                          << " size=" << size << " img_size=" << img_size << std::endl;
                std::fclose(f);
                return -EIO;
            }

            if (fseeko(f, file_pos, SEEK_SET) != 0) {
                std::cerr << "[-] write fseeko SET failed: " << std::strerror(errno) << std::endl;
                std::fclose(f);
                return -EIO;
            }

            size_t bytes_written = std::fwrite(buf, 1, size, f);
            if (bytes_written < size || std::ferror(f)) {
                std::cerr << "[-] write fwrite failed: written=" << bytes_written
                          << " expected=" << size << " errno=" << std::strerror(errno) << std::endl;
                std::fclose(f);
                return -EIO;
            }

            uint32_t old_size = g_kvx_meta.ent[i].size;
            uint32_t new_end_offset = (uint32_t)((uint64_t)offset + bytes_written);

            if (new_end_offset > old_size) {
                g_kvx_meta.ent[i].size = new_end_offset;
            } else {
                off_t truncate_pos = lba_to_offset(g_kvx_meta.ent[i].start_lba, (uint64_t)new_end_offset);
                if (fseeko(f, truncate_pos, SEEK_SET) == 0) {
                    uint32_t bytes_to_zero = old_size - new_end_offset;
                    char zero_chunk[KVX_SECTOR_SZ] = {0};
                    while (bytes_to_zero > 0) {
                        size_t write_now = (bytes_to_zero > KVX_SECTOR_SZ) ? KVX_SECTOR_SZ : bytes_to_zero;
                        std::fwrite(zero_chunk, 1, write_now, f);
                        bytes_to_zero -= write_now;
                    }
                }
                g_kvx_meta.ent[i].size = new_end_offset;
            }

            std::fflush(f);
            fsync(fileno(f));
            std::fclose(f);

            kvx_normalize_next_free_lba();
            save_meta();
            DBG_LOG("write OK -> path=" << path << " new_size=" << g_kvx_meta.ent[i].size);
            return (int)bytes_written;
        }
    }
    return -ENOENT;
}

static int kms_fuse_utimens(const char* path, const struct timespec tv[2], struct fuse_file_info* fi) {
    (void)path; (void)tv; (void)fi;
    return 0;
}

static const struct fuse_operations kms_oper = []{
    struct fuse_operations op;
    std::memset(&op, 0, sizeof(op));
    op.getattr  = kms_fuse_getattr;
    op.mkdir    = kms_fuse_mkdir;
    op.rmdir    = kms_fuse_rmdir;
    op.unlink   = kms_fuse_unlink;
    op.rename   = kms_fuse_rename;
    op.truncate = kms_fuse_truncate;
    op.readdir  = kms_fuse_readdir;
    op.create   = kms_fuse_create;
    op.open     = kms_fuse_open;
    op.read     = kms_fuse_read;
    op.write    = kms_fuse_write;
    op.utimens  = kms_fuse_utimens;
    return op;
}();

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cout << "Kullanım:\n"
                  << "  Mount etmek için:    kms -m /path/to/file.img /path/to/directory [-f] [-d]\n"
                  << "  Unmount etmek için:  kms -u /path/to/directory\n"
                  << "  Formatlamak için:    kms /path/to/file.img --format [-d]\n";
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "-d") {
            g_debug = true;
            break;
        }
    }

    std::string arg1 = argv[1];
    std::string arg2 = argv[2];

    if (arg2 == "--format" || arg2 == "-F") {
        g_img_path = arg1;
        return format_kuvixfs(arg1);
    }

    if (arg1 == "--format" || arg1 == "-F") {
        g_img_path = arg2;
        return format_kuvixfs(arg2);
    }

    if (arg1 == "-u") {
        std::string target_dir = arg2;
        std::string cmd = "fusermount3 -u " + target_dir;
        std::cout << "[*] " << target_dir << " bağlantısı kesiliyor..." << std::endl;
        int res = std::system(cmd.c_str());
        if (res == 0) {
            std::cout << "[+] Başarıyla unmount edildi." << std::endl;
        } else {
            std::cerr << "[-] Hata: Unmount edilemedi!" << std::endl;
        }
        return res;
    }

    if (arg1 == "-m" && argc >= 4) {
        char resolved_img[PATH_MAX];
        if (realpath(argv[2], resolved_img) != nullptr) {
            g_img_path = resolved_img;
        } else {
            g_img_path = argv[2];
        }

        char resolved_mount[PATH_MAX];
        std::string mount_str = argv[3];
        if (realpath(argv[3], resolved_mount) != nullptr) {
            mount_str = resolved_mount;
        }
        std::vector<char> mount_buf(mount_str.begin(), mount_str.end());
        mount_buf.push_back('\0');
        char* mount_dir = mount_buf.data();

        bool foreground = g_debug;
        for (int i = 1; i < argc; i++) {
            if (std::string(argv[i]) == "-f" || std::string(argv[i]) == "-d") {
                foreground = true;
            }
        }

        bool is_kvx_part = false;
        bool is_fat_part = false;
        if (!select_partition_if_needed(g_img_path, g_part_start_lba, is_kvx_part, is_fat_part)) {
            return 1;
        }

        if (is_fat_part) {
            if (!fat32_init_volume(g_img_path, g_fat)) {
                std::cerr << "[-] HATA: Geçerli bir FAT32 BPB bulunamadı!" << std::endl;
                return 1;
            }
            g_backend = ActiveBackend::FAT32;
            std::cout << "[*] Aktif Dosya Sistemi: FAT32 (Root Clus: " << g_fat.root_clus
                      << ", Cluster Bytes: " << g_fat.cluster_bytes << ")" << std::endl;
            kms.Mount(mount_dir, 0, FileSystemType::FAT16);
        } else {
            if (!load_meta()) {
                std::cerr << "[-] HATA: Geçerli bir KuvixFS imajı bulunamadı veya formatı hatalı!" << std::endl;
                return 1;
            }
            g_backend = ActiveBackend::KuvixFS;
            std::cout << "[*] Aktif Dosya Sistemi: KuvixFS" << std::endl;
            kms.Mount(mount_dir, 0, FileSystemType::KuvixFS);
        }

        std::cout << "[+] " << g_img_path << " imajı " << mount_dir << " konumuna bağlanıyor..." << std::endl;

        std::vector<char*> fuse_argv;
        fuse_argv.push_back(argv[0]);
        fuse_argv.push_back((char*)"-s");
        if (foreground) {
            fuse_argv.push_back((char*)"-f");
        }
        fuse_argv.push_back(mount_dir);

        int fuse_res = fuse_main((int)fuse_argv.size(), fuse_argv.data(), &kms_oper, NULL);
        DBG_LOG("fuse_main sonlandı, çıkış kodu: " << fuse_res);
        if (fuse_res != 0) {
            std::cerr << "[-] FUSE Hata Kodu: " << fuse_res << std::endl;
        }
        return fuse_res;
    }

    return 1;
}