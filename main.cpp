#define FUSE_USE_VERSION 31

#include <fuse3/fuse.h>
#include <iostream>
#include <string>
#include <cstring>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <cstdlib>
#include <vector>
#include <climits>
#include "include/KMS.hpp"

// --- KUVIXFS YAPILARI ---
#define KVX_MAGIC     "KVXFS1"
#define KVX_MAX_FILES 256
#define KVX_DIR_SIZE  0xFFFFFFFFu
#define KVX_META_LBA  2048u
#define KVX_SECTOR_SZ 512u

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

static kvx_meta_t g_kvx_meta;
static KuvixFSMountSystem kms;
static std::string g_img_path = "";
static bool g_debug = false;

#define DBG_LOG(expr) do { if (g_debug) { std::cerr << "[DBG] " << expr << std::endl; } } while(0)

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

static bool load_meta() {
    FILE* f = std::fopen(g_img_path.c_str(), "rb");
    if (!f) return false;

    if (std::fseek(f, (long)(KVX_META_LBA * KVX_SECTOR_SZ), SEEK_SET) != 0) {
        std::fclose(f);
        return false;
    }

    if (std::fread(&g_kvx_meta, sizeof(kvx_meta_t), 1, f) != 1) {
        std::fclose(f);
        return false;
    }
    std::fclose(f);

    std::cout << "[DEBUG] Okunan KuvixFS Magic: " << std::string(g_kvx_meta.magic, 6) << std::endl;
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

    if (std::fseek(f, (long)(KVX_META_LBA * KVX_SECTOR_SZ), SEEK_SET) == 0) {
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

    if (std::fseek(f, (long)(KVX_META_LBA * KVX_SECTOR_SZ), SEEK_SET) != 0) {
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
              << " (Ilk veri LBA: " << fresh_meta.next_free_lba << ")" << std::endl;
    return 0;
}

static int kms_fuse_getattr(const char* path, struct stat* stbuf, struct fuse_file_info* fi) {
    (void)fi;
    std::memset(stbuf, 0, sizeof(struct stat));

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

static int kms_fuse_mkdir(const char* path, mode_t mode) {
    (void)mode;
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

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            if (g_kvx_meta.ent[i].size == KVX_DIR_SIZE) return -EISDIR;

            g_kvx_meta.ent[i].size = (uint32_t)size;
            if (size == 0 && g_kvx_meta.ent[i].start_lba > 0) {
                FILE* f = std::fopen(g_img_path.c_str(), "r+b");
                if (f) {
                    uint64_t file_pos = (uint64_t)g_kvx_meta.ent[i].start_lba * KVX_SECTOR_SZ;
                    if (std::fseek(f, (long)file_pos, SEEK_SET) == 0) {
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
    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            if (g_kvx_meta.ent[i].size == KVX_DIR_SIZE) return -EISDIR;

            if (g_kvx_meta.ent[i].start_lba > 0) {
                FILE* f = std::fopen(g_img_path.c_str(), "r+b");
                if (f) {
                    uint64_t file_pos = (uint64_t)g_kvx_meta.ent[i].start_lba * KVX_SECTOR_SZ;
                    uint32_t sectors_used = (g_kvx_meta.ent[i].size + KVX_SECTOR_SZ - 1) / KVX_SECTOR_SZ;
                    if (std::fseek(f, (long)file_pos, SEEK_SET) == 0) {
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

    for (int i = 0; i < KVX_MAX_FILES; i++) {
        if (g_kvx_meta.ent[i].used && std::strcmp(g_kvx_meta.ent[i].path, path) == 0) {
            if (g_kvx_meta.ent[i].size == KVX_DIR_SIZE) return -EISDIR;
            if ((uint64_t)offset >= g_kvx_meta.ent[i].size) return 0;

            uint64_t avail = (uint64_t)g_kvx_meta.ent[i].size - (uint64_t)offset;
            if ((uint64_t)size > avail) {
                size = (size_t)avail;
            }

            uint64_t file_pos = (uint64_t)g_kvx_meta.ent[i].start_lba * KVX_SECTOR_SZ + (uint64_t)offset;
            std::cerr << "[DEBUG READ] path=" << path
                      << " lba=" << g_kvx_meta.ent[i].start_lba
                      << " size=" << g_kvx_meta.ent[i].size
                      << " req=" << size
                      << " pos=" << file_pos << std::endl;

            FILE* f = std::fopen(g_img_path.c_str(), "rb");
            if (!f) {
                std::cerr << "[DEBUG READ] fopen failed: " << std::strerror(errno) << std::endl;
                return -EIO;
            }

            if (std::fseek(f, (long)file_pos, SEEK_SET) != 0) {
                std::cerr << "[DEBUG READ] fseek failed: " << std::strerror(errno) << std::endl;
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

            off_t file_pos = (off_t)g_kvx_meta.ent[i].start_lba * (off_t)KVX_SECTOR_SZ + offset;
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
                off_t truncate_pos = (off_t)g_kvx_meta.ent[i].start_lba * (off_t)KVX_SECTOR_SZ + (off_t)new_end_offset;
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
        return format_kuvixfs(arg1);
    }

    if (arg1 == "--format" || arg1 == "-F") {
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

        if (!load_meta()) {
            std::cerr << "[-] HATA: Geçerli bir KuvixFS imajı bulunamadı veya formatı hatalı!" << std::endl;
            return 1;
        }

        std::cout << "[*] Aktif Dosya Sistemi: KuvixFS" << std::endl;
        kms.Mount(mount_dir, 0, FileSystemType::KuvixFS);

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