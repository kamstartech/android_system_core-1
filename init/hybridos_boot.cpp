/*
 * Copyright (C) 2026 HybridOS Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// HybridOS Boot -- Dynamic Linux distribution handover from Android init.
//
// Follows the exact same boot flow as the hybris initrd (mer-hybris/hybris-boot):
//   1. mount $DATA_PARTITION /data
//   2. mount --bind /data/.stowaways/$OS /target
//   3. mount --bind /data /target/data
//   4. exec switch_root /target /sbin/preinit
//
// The key insight: bind-mounting the rootfs to /target creates an independent
// mount point. SwitchRoot's MS_MOVE can then safely move /data without pulling
// the rug from under /target, because /target is its own mount.
//
// Supports any hybris-based (SailfishOS) or Halium-based (Ubuntu Touch,
// Droidian, Mobian) distribution. The distro rootfs lives at
// /data/.stowaway/<name>/ and must contain a valid init binary.
//
// LXC android container setup is NOT done here -- it's handled later by
// droid-hal-init inside the booted distro, exactly as in stock hybris.

#include "hybridos_boot.h"
#include "util.h"

#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <mntent.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/strings.h>

using android::base::ReadFileToString;
using android::base::StartsWith;
using android::base::Trim;

namespace android {
namespace init {

namespace {

// Candidate init binaries, checked in order (same priority as hybris initrd).
// SailfishOS uses /sbin/preinit, Halium-based use /sbin/init or systemd directly.
const std::vector<std::string> kInitCandidates = {
    "/sbin/preinit",
    "/sbin/init",
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
};

// Staging mount point for distro rootfs -- matches hybris initrd's /target.
// Bind-mounting the rootfs here creates an independent mount point so that
// SwitchRoot's MS_MOVE of /data doesn't conflict.
constexpr const char* kTarget = "/hybridos_target";

void MkdirP(const std::string& path, mode_t mode) {
    std::string current;
    for (const auto& component : android::base::Split(path, "/")) {
        if (component.empty()) {
            current = "/";
            continue;
        }
        current += component + "/";
        mkdir(current.c_str(), mode);
    }
}

// HybridOS switch_root — mirrors the proven trampoline strategy:
//   Phase 1: Mount essential virtual filesystems inside new_root
//   Phase 2: Collect all mounts to lazy-unmount (NOT MS_MOVE)
//   Phase 3: Lazy-unmount in reverse order (skip /, new_root, /data)
//   Phase 4: MS_REC|MS_PRIVATE to disable shared propagation
//   Phase 5: Pivot — chdir, MS_MOVE, chroot
//
// The old MS_MOVE-everything approach failed because Android has 130+ mounts
// (APEX, overlays, dm, etc.) that reject MS_MOVE. The trampoline's lazy-unmount
// strategy works because we only need the distro rootfs and /data after pivot.
bool HybridOSSwitchRoot(const std::string& new_root) {
    size_t nr_len = new_root.size();

    // ── Phase 1: Mount essential filesystems inside new_root ──
    // systemd/preinit absolutely need /proc, /sys, /dev, /dev/pts, /run
    struct EssentialMount {
        const char* rel;
        const char* fstype;
        unsigned long flags;
        const char* opts;
    };
    const EssentialMount essential[] = {
        { "/proc",    "proc",     0,                        nullptr },
        { "/sys",     "sysfs",    0,                        nullptr },
        { "/dev",     "devtmpfs", 0,                        nullptr },
        { "/dev/pts", "devpts",   0,                        nullptr },
        { "/run",     "tmpfs",    MS_NOSUID | MS_NODEV,     "mode=0755" },
    };
    for (const auto& e : essential) {
        std::string path = new_root + e.rel;
        MkdirP(path, 0755);
        if (mount(e.fstype, path.c_str(), e.fstype, e.flags, e.opts) != 0) {
            PLOG(WARNING) << "HybridOS: mount " << e.rel << " inside target";
        } else {
            LOG(INFO) << "HybridOS: mounted " << e.rel << " inside target";
        }
    }

    // ── Phase 2: Collect all mounts to lazy-unmount ──
    auto fp = std::unique_ptr<std::FILE, decltype(&endmntent)>{
        setmntent("/proc/mounts", "re"), endmntent};
    if (!fp) {
        PLOG(ERROR) << "HybridOS: failed to open /proc/mounts";
        return false;
    }

    std::vector<std::string> to_unmount;
    mntent* me;
    while ((me = getmntent(fp.get())) != nullptr) {
        std::string mnt = me->mnt_dir;
        // Keep: root filesystem
        if (mnt == "/") continue;
        // Keep: new_root and everything under it (our target + essentials)
        if (mnt == new_root) continue;
        if (StartsWith(mnt, new_root + "/")) continue;
        // Keep: /data mounts — lazy-unmounting sda22 triggers EXT4 remount-ro
        // which flips the data partition read-only and breaks our bind-mount
        if (StartsWith(mnt, "/data")) continue;
        // Keep: /realdata if it exists (trampoline bind-mount of /data)
        if (mnt == "/realdata") continue;

        to_unmount.push_back(mnt);
    }
    fp.reset();

    LOG(INFO) << "HybridOS: lazy-unmounting " << to_unmount.size() << " unneeded mounts";

    // ── Phase 3: Lazy-unmount in reverse order (children before parents) ──
    for (int i = static_cast<int>(to_unmount.size()) - 1; i >= 0; i--) {
        if (umount2(to_unmount[i].c_str(), MNT_DETACH) != 0) {
            PLOG(INFO) << "HybridOS: umount " << to_unmount[i];
        }
    }

    // ── Phase 4: Disable shared mount propagation ──
    // Android mounts everything MS_SHARED. MS_MOVE fails on shared mounts.
    if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
        PLOG(WARNING) << "HybridOS: failed to set MS_REC|MS_PRIVATE on /";
    } else {
        LOG(INFO) << "HybridOS: disabled shared mount propagation";
    }

    // ── Phase 5: Verify cleanup ──
    {
        auto fp2 = std::unique_ptr<std::FILE, decltype(&endmntent)>{
            setmntent("/proc/mounts", "re"), endmntent};
        if (fp2) {
            int remaining = 0;
            mntent* me2;
            while ((me2 = getmntent(fp2.get())) != nullptr) {
                LOG(INFO) << "HybridOS: remaining: " << me2->mnt_dir
                          << " (" << me2->mnt_type << ")";
                remaining++;
            }
            LOG(INFO) << "HybridOS: " << remaining << " mounts remaining after cleanup";
        }
    }

    // ── Phase 6: Pivot — chdir, MS_MOVE, chroot ──
    if (chdir(new_root.c_str()) != 0) {
        PLOG(ERROR) << "HybridOS: chdir to new_root failed";
        return false;
    }

    if (mount(new_root.c_str(), "/", nullptr, MS_MOVE, nullptr) != 0) {
        PLOG(ERROR) << "HybridOS: MS_MOVE to / failed";
        return false;
    }

    if (chroot(".") != 0) {
        PLOG(ERROR) << "HybridOS: chroot failed";
        return false;
    }

    LOG(INFO) << "HybridOS: switch_root complete, new root is /";
    return true;
}

}  // namespace

std::string ReadHybridOSBootFlag() {
    std::string content;
    if (!ReadFileToString(kHybridOSBootFlag, &content)) {
        return "";
    }
    // First line only, trimmed
    auto lines = android::base::Split(content, "\n");
    if (lines.empty()) return "";
    return Trim(lines[0]);
}

void ClearHybridOSBootFlag() {
    if (unlink(kHybridOSBootFlag) != 0) {
        PLOG(WARNING) << "HybridOS: failed to clear boot flag";
    } else {
        LOG(INFO) << "HybridOS: boot flag cleared (one-shot)";
    }
}

bool WaitForData(int timeout_secs) {
    struct stat st_root;
    stat("/", &st_root);

    for (int i = 0; i < timeout_secs; i++) {
        struct stat st;
        if (stat("/data/.stowaway", &st) == 0 && S_ISDIR(st.st_mode)) {
            LOG(INFO) << "HybridOS: /data available after " << i << "s";
            return true;
        }
        // If /data is mounted but .stowaway is absent, fail fast rather than
        // spinning the full timeout. On FBE/ICE devices /data/unencrypted is
        // visible immediately after dm-default-key setup (vold creates it with
        // no per-file fscrypt policy). If it exists but .stowaway doesn't, CE
        // data is locked -- we cannot proceed and waiting won't help.
        struct stat st_data;
        if (stat("/data", &st_data) == 0 && st_data.st_dev != st_root.st_dev) {
            struct stat st_fbe;
            if (stat("/data/unencrypted", &st_fbe) == 0) {
                LOG(ERROR) << "HybridOS: FBE/ICE active, .stowaway not accessible "
                              "pre-unlock -- trigger boot after vold.post_fs_data_done=1";
                return false;
            }
            // Non-FBE: .stowaway should be visible immediately if installed.
            // Allow a short grace period for slow flash, then give up.
            if (i >= 3) {
                LOG(ERROR) << "HybridOS: /data mounted but .stowaway absent after "
                           << i << "s -- distro not installed?";
                return false;
            }
        }
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    LOG(ERROR) << "HybridOS: /data not available after " << timeout_secs << "s";
    return false;
}

std::string FindDistroInit(const std::string& rootfs) {
    for (const auto& candidate : kInitCandidates) {
        std::string path = rootfs + candidate;
        struct stat st;
        if (stat(path.c_str(), &st) == 0 || lstat(path.c_str(), &st) == 0) {
            LOG(INFO) << "HybridOS: found init at " << candidate;
            return candidate;
        }
    }
    return "";
}

void DoHybridOSBoot(const std::string& distro) {
    LOG(INFO) << "HybridOS: booting into " << distro;

    // 1. Clear flag first -- prevents boot loop on failure
    ClearHybridOSBootFlag();

    // 2. Resolve rootfs path
    std::string rootfs = std::string(kStowawayBase) + "/" + distro;
    struct stat st;
    if (stat(rootfs.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        LOG(ERROR) << "HybridOS: rootfs not found at " << rootfs;
        return;
    }

    // 3. Find init binary
    std::string init_path = FindDistroInit(rootfs);
    if (init_path.empty()) {
        LOG(ERROR) << "HybridOS: no init binary found in " << rootfs;
        return;
    }

    LOG(INFO) << "HybridOS: rootfs=" << rootfs << " init=" << init_path;

    // 3.5 Kill all child processes -- at this boot stage (post-fs-data),
    // ueventd, logd, apexd, and similar early services are running.
    // They must be stopped before switch_root or they'll become zombies
    // holding open file descriptors to old mount points.
    // We're PID 1, so SIGKILL to -1 kills all children.
    LOG(INFO) << "HybridOS: killing all child processes before switch_root";
    kill(-1, SIGKILL);
    // Reap zombies
    for (int i = 0; i < 50; ++i) {
        if (waitpid(-1, nullptr, WNOHANG) <= 0) break;
    }
    // Brief pause to let processes die
    usleep(100000);  // 100ms

    // ---- Hybris initrd mount_stowaways() pattern ----
    // The hybris initrd does:
    //   mount --bind /data/.stowaways/$OS /target
    //   mount --bind /data /target/data
    //   exec switch_root /target /sbin/preinit
    //
    // Bind-mounting the rootfs to /target creates an independent mount point.
    // This lets SwitchRoot safely MS_MOVE /data without conflict, because
    // /target is NOT a subdirectory of /data from the mount table's perspective.

    // 4. Bind mount rootfs to staging target
    MkdirP(kTarget, 0755);
    if (mount(rootfs.c_str(), kTarget, nullptr, MS_BIND, nullptr) != 0) {
        PLOG(ERROR) << "HybridOS: failed to bind rootfs to " << kTarget;
        return;
    }
    LOG(INFO) << "HybridOS: rootfs bound to " << kTarget;

    // 5. Bind /data into target (so distro can access userdata)
    std::string target_data = std::string(kTarget) + "/data";
    MkdirP(target_data, 0755);
    if (mount("/data", target_data.c_str(), nullptr, MS_BIND, nullptr) != 0) {
        PLOG(WARNING) << "HybridOS: failed to bind /data into target";
    }

    // 5b. Set SELinux to permissive BEFORE switch_root.
    // After switch_root, /sys/fs/selinux is lost (lazy-unmounted in phase 3).
    {
        int se_fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);
        if (se_fd >= 0) {
            write(se_fd, "0", 1);
            close(se_fd);
            LOG(INFO) << "HybridOS: SELinux set to permissive (pre-switch)";
        }
    }

    // 5c. Bind-mount hardware partitions INTO the target so they survive switch_root.
    //
    // Why bind-mount instead of mounting raw block devices:
    //   - System and vendor use retrofitted dynamic partitions (device-mapper dm-X).
    //     sde48/sde47 are raw backing devices wrapped by dm-verity — NOT directly
    //     mountable as usable system/vendor filesystems.
    //   - After switch_root, /dev is fresh devtmpfs with NO device nodes —
    //     neither /dev/block/sde* nor /dev/block/dm-* exist (Android used tmpfs
    //     for /dev and ueventd created nodes; both gone after pivot).
    //   - By bind-mounting the ALREADY MOUNTED Android filesystems, we inherit
    //     the correct device-mapper + overlay setup.
    //   - HybridOSSwitchRoot preserves all mounts under kTarget — they become
    //     root-level mounts in the distro after pivot.
    {
        std::string t = kTarget;
        auto mk = [&](const char* sub) { MkdirP(t + sub, 0755); };
        int r;

        // System: NON-recursive bind of / (dm-1 = system partition via dm-verity).
        // Non-recursive excludes /proc, /sys, /dev, /data sub-mounts — we only
        // want the system ext4 content.
        mk("/system_root");
        r = mount("/", (t + "/system_root").c_str(), nullptr, MS_BIND, nullptr);
        LOG(INFO) << "HybridOS: bind /system_root: "
                  << (r == 0 ? "OK" : strerror(errno));

        // Hybris convention: /system = /system_root/system
        mk("/system");
        if (r == 0) {
            r = mount((t + "/system_root/system").c_str(),
                      (t + "/system").c_str(), nullptr, MS_BIND, nullptr);
            LOG(INFO) << "HybridOS: bind /system: "
                      << (r == 0 ? "OK" : strerror(errno));
        }

        // Vendor: RECURSIVE bind to include firmware sub-mounts + overlays.
        // Carries: /vendor (dm-2 + overlay) + /vendor/firmware_mnt (sde46) +
        //          /vendor/dsp (sde44 + overlay) + /vendor/bt_firmware (sde24)
        mk("/vendor");
        mk("/vendor/firmware_mnt");
        mk("/vendor/dsp");
        mk("/vendor/bt_firmware");
        r = mount("/vendor", (t + "/vendor").c_str(), nullptr,
                  MS_BIND | MS_REC, nullptr);
        LOG(INFO) << "HybridOS: rbind /vendor (recursive): "
                  << (r == 0 ? "OK" : strerror(errno));

        // Persist partition (raw sda15)
        mk("/mnt/vendor/persist");
        r = mount("/mnt/vendor/persist", (t + "/mnt/vendor/persist").c_str(),
                  nullptr, MS_BIND, nullptr);
        LOG(INFO) << "HybridOS: bind persist: "
                  << (r == 0 ? "OK" : strerror(errno));

        // configfs (fresh mount — needed for USB gadget configuration)
        mk("/config");
        r = mount("none", (t + "/config").c_str(), "configfs", 0, nullptr);
        LOG(INFO) << "HybridOS: mount configfs: "
                  << (r == 0 ? "OK" : strerror(errno));
    }

    // 6. Pre-flight: verify the init binary is executable BEFORE switch_root.
    // switch_root is the point of no return -- if execv fails after it, Android
    // init is left running inside the distro rootfs with no access to its own
    // /system files, causing SelabelInitialize() to LOG(FATAL) and crash-loop.
    //
    // Accepts two formats:
    //   - ELF binaries (magic \x7fELF) -- Kali, Ubuntu, most distros
    //   - Shell scripts (shebang #!)   -- SailfishOS /sbin/preinit
    // For scripts, we also verify the interpreter exists in the rootfs.
    {
        std::string init_verify = std::string(kTarget) + init_path;
        int fd = open(init_verify.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            PLOG(ERROR) << "HybridOS: cannot open init binary " << init_verify
                        << " -- aborting (ICE not active? file missing?)";
            umount2(kTarget, MNT_DETACH);
            return;
        }
        unsigned char magic[4] = {};
        ssize_t nread = read(fd, magic, 4);

        bool elf_ok = (nread == 4 &&
                       magic[0] == 0x7f && magic[1] == 'E' &&
                       magic[2] == 'L'  && magic[3] == 'F');
        bool script_ok = (nread >= 2 && magic[0] == '#' && magic[1] == '!');

        if (script_ok) {
            // Shell script init (e.g., SailfishOS /sbin/preinit).
            // Parse the shebang line to find and verify the interpreter.
            lseek(fd, 0, SEEK_SET);
            char shebang[256] = {};
            ssize_t n = read(fd, shebang, sizeof(shebang) - 1);
            close(fd);

            if (n > 2) {
                char* interp = shebang + 2;
                while (*interp == ' ' || *interp == '\t') interp++;
                char* end = interp;
                while (*end && *end != '\n' && *end != '\r' &&
                       *end != ' '  && *end != '\t') end++;
                *end = '\0';

                if (*interp == '/') {
                    std::string interp_path = std::string(kTarget) + interp;
                    struct stat st_interp;
                    if (stat(interp_path.c_str(), &st_interp) != 0) {
                        LOG(ERROR) << "HybridOS: script interpreter " << interp
                                   << " not found in rootfs -- aborting";
                        umount2(kTarget, MNT_DETACH);
                        return;
                    }
                    LOG(INFO) << "HybridOS: init is script (interpreter: "
                              << interp << ") -- verified OK";
                } else {
                    LOG(WARNING) << "HybridOS: script has non-absolute interpreter"
                                 << " -- proceeding anyway";
                }
            }
        } else {
            close(fd);
            if (!elf_ok) {
                LOG(ERROR) << "HybridOS: init binary is not a valid ELF or script "
                              "(encrypted? wrong arch?)";
                umount2(kTarget, MNT_DETACH);
                return;
            }
            LOG(INFO) << "HybridOS: init binary verified as ELF -- proceeding";
        }
        LOG(INFO) << "HybridOS: pre-flight OK -- proceeding with switch_root";
    }

    // 7. Disable mdev/ueventd hotplug before switch (hybris does this too)
    {
        int hotplug_fd = open("/proc/sys/kernel/hotplug", O_WRONLY);
        if (hotplug_fd >= 0) {
            write(hotplug_fd, "\n", 1);
            close(hotplug_fd);
        }
    }

    // 7b. Disable hardware watchdog — Android's shutdown sequence may have
    // started one.  Writing the magic 'V' character performs a "Magic Close"
    // which tells the driver to stop the watchdog timer.  Without this, the
    // watchdog fires ~60s after Android shutdown began and forces a hard reboot.
    {
        int wd = open("/dev/watchdog", O_WRONLY | O_CLOEXEC);
        if (wd >= 0) {
            write(wd, "V", 1);
            close(wd);
            LOG(INFO) << "HybridOS: disabled hardware watchdog";
        }
    }

    // 7c. Pre-switch debug log — written BEFORE switch_root while /data is
    // guaranteed writable.  This survives reboot for post-mortem analysis.
    {
        FILE* dbg = fopen("/data/.stowaway/switch_root_debug.log", "we");
        if (dbg) {
            fprintf(dbg, "=== PRE switch_root (init path) ===\n");
            fprintf(dbg, "rootfs=%s  init=%s  pid=%d\n",
                    rootfs.c_str(), init_path.c_str(), getpid());
            struct stat st2;
            fprintf(dbg, "target stat=%d  target/data stat=%d\n",
                    stat(kTarget, &st2),
                    stat((std::string(kTarget) + "/data").c_str(), &st2));
            std::string init_full = std::string(kTarget) + init_path;
            fprintf(dbg, "target%s stat=%d\n", init_path.c_str(),
                    stat(init_full.c_str(), &st2));
            if (stat(init_full.c_str(), &st2) == 0)
                fprintf(dbg, "  init mode=0%o size=%ld\n", st2.st_mode, (long)st2.st_size);
            // Dump /proc/mounts snapshot
            FILE* mfp = fopen("/proc/mounts", "re");
            if (mfp) {
                char line[512];
                int n = 0;
                fprintf(dbg, "\n--- /proc/mounts ---\n");
                while (fgets(line, sizeof(line), mfp) && n < 150) {
                    fputs(line, dbg);
                    n++;
                }
                fclose(mfp);
            }
            fflush(dbg);
            fclose(dbg);
        }
    }

    // 8. switch_root — lazy-unmount unneeded mounts, mount essentials, pivot
    LOG(INFO) << "HybridOS: switch_root to " << kTarget;
    if (!HybridOSSwitchRoot(kTarget)) {
        PLOG(ERROR) << "HybridOS: switch_root failed, aborting handover";
        return;
    }

    // After SwitchRoot, we're now in the distro rootfs as /
    // /data is accessible at /data (kept during lazy-unmount)

    // 9. Clean environment for Linux init
    unsetenv("ANDROID_ROOT");
    unsetenv("ANDROID_DATA");
    unsetenv("ANDROID_STORAGE");
    unsetenv("EXTERNAL_STORAGE");
    unsetenv("ANDROID_RUNTIME_ROOT");
    unsetenv("ANDROID_TZDATA_ROOT");
    unsetenv("ANDROID_I18N_ROOT");
    unsetenv("ANDROID_ART_ROOT");
    unsetenv("BOOTCLASSPATH");
    unsetenv("DEX2OATBOOTCLASSPATH");
    unsetenv("LD_LIBRARY_PATH");
    unsetenv("LD_PRELOAD");
    setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    setenv("HOME", "/root", 1);
    setenv("TERM", "linux", 1);

    // 10. Remount root as read-write (the bind-mount from /data is likely
    // already RW, but preinit and systemd both expect a RW root)
    mount(nullptr, "/", nullptr, MS_REMOUNT | MS_NOATIME, nullptr);

    // 10b. Fix /proc — Android mounts it with hidepid=2,gid=3009 which prevents
    // non-root processes from seeing other PIDs. On kernel 4.9, proc options are
    // per-superblock, so a fresh mount inherits hidepid. Use MS_REMOUNT to clear it.
    if (mount(nullptr, "/proc", nullptr, MS_REMOUNT, "hidepid=0") != 0) {
        // Fallback: try full remount
        mount("proc", "/proc", "proc", MS_REMOUNT, "hidepid=0");
    }
    LOG(INFO) << "HybridOS: remounted /proc with hidepid=0";

    // 10c. Clean up stale duplicate mounts from pre-pivot essential mounts.
    // During switch_root, the essential mounts we placed at /hybridos_target/proc
    // etc. ended up at /data/.stowaway/<distro>/proc after MS_MOVE of /data.
    // These are harmless but confusing — lazy-unmount them.
    {
        std::string stale_prefix = std::string("/data/.stowaway/") + distro + "/";
        const char* stale_suffixes[] = {"proc", "sys", "dev/pts", "dev", "run", nullptr};
        for (const char** s = stale_suffixes; *s; ++s) {
            std::string stale = stale_prefix + *s;
            umount2(stale.c_str(), MNT_DETACH);
        }
        LOG(INFO) << "HybridOS: cleaned up stale pre-pivot mounts";
    }

    // 10d. Populate /dev/block/ with device nodes from sysfs.
    // After switch_root, devtmpfs is fresh — /dev/block/ doesn't exist.
    // Android's /dev was tmpfs with ueventd-created nodes, now gone.
    // Read major:minor from /sys/block/*/dev and create nodes via mknod.
    // Also create /dev/sdXX symlinks for backward compatibility.
    {
        mkdir("/dev/block", 0755);
        int created = 0;
        DIR* sys_block = opendir("/sys/block");
        if (sys_block) {
            struct dirent* disk;
            while ((disk = readdir(sys_block)) != nullptr) {
                if (disk->d_name[0] == '.') continue;
                if (strncmp(disk->d_name, "sd", 2) != 0 &&
                    strncmp(disk->d_name, "mmcblk", 6) != 0 &&
                    strncmp(disk->d_name, "loop", 4) != 0) continue;

                // Whole-disk device node
                std::string dev_file = std::string("/sys/block/")
                                       + disk->d_name + "/dev";
                std::string content;
                if (ReadFileToString(dev_file, &content)) {
                    int maj, min;
                    if (sscanf(Trim(content).c_str(), "%d:%d", &maj, &min) == 2) {
                        std::string node = std::string("/dev/block/")
                                           + disk->d_name;
                        if (mknod(node.c_str(), S_IFBLK | 0660,
                                  makedev(maj, min)) == 0) {
                            created++;
                            symlink(node.c_str(),
                                    (std::string("/dev/") + disk->d_name).c_str());
                        }
                    }
                }

                // Partition device nodes: /sys/block/sdX/sdXN/dev
                std::string disk_dir = std::string("/sys/block/")
                                       + disk->d_name;
                DIR* parts = opendir(disk_dir.c_str());
                if (parts) {
                    struct dirent* part;
                    while ((part = readdir(parts)) != nullptr) {
                        if (part->d_name[0] == '.') continue;
                        if (strncmp(part->d_name, disk->d_name,
                                    strlen(disk->d_name)) != 0) continue;
                        std::string pfile = disk_dir + "/"
                                            + part->d_name + "/dev";
                        std::string pcontent;
                        if (ReadFileToString(pfile, &pcontent)) {
                            int pmaj, pmin;
                            if (sscanf(Trim(pcontent).c_str(), "%d:%d",
                                       &pmaj, &pmin) == 2) {
                                std::string pnode = std::string("/dev/block/")
                                                    + part->d_name;
                                if (mknod(pnode.c_str(), S_IFBLK | 0660,
                                          makedev(pmaj, pmin)) == 0) {
                                    created++;
                                    symlink(pnode.c_str(),
                                            (std::string("/dev/")
                                             + part->d_name).c_str());
                                }
                            }
                        }
                    }
                    closedir(parts);
                }
            }
            closedir(sys_block);
        }

        // Also create device-mapper nodes (dm-X) from /sys/block/dm-*
        // These are critical for retrofitted dynamic partitions.
        {
            DIR* sys_block2 = opendir("/sys/block");
            if (sys_block2) {
                struct dirent* de;
                while ((de = readdir(sys_block2)) != nullptr) {
                    if (strncmp(de->d_name, "dm-", 3) != 0) continue;
                    std::string dev_file = std::string("/sys/block/")
                                           + de->d_name + "/dev";
                    std::string content;
                    if (ReadFileToString(dev_file, &content)) {
                        int maj, min;
                        if (sscanf(Trim(content).c_str(), "%d:%d",
                                   &maj, &min) == 2) {
                            std::string node = std::string("/dev/block/")
                                               + de->d_name;
                            if (mknod(node.c_str(), S_IFBLK | 0660,
                                      makedev(maj, min)) == 0) {
                                created++;
                                symlink(node.c_str(),
                                        (std::string("/dev/")
                                         + de->d_name).c_str());
                            }
                        }
                    }
                }
                closedir(sys_block2);
            }
        }
        LOG(INFO) << "HybridOS: created " << created
                  << " block device nodes from sysfs";
    }

    // 11. Post-switch debug log — append to the pre-switch log
    {
        FILE* dbg = fopen("/data/.stowaway/switch_root_debug.log", "ae");
        if (dbg) {
            struct stat st2;
            fprintf(dbg, "\n=== POST switch_root (init path) ===\n");
            fprintf(dbg, "chroot OK, pid=%d\n", getpid());
            fprintf(dbg, "stat(%s)=%d\n", init_path.c_str(),
                    stat(init_path.c_str(), &st2));
            if (stat(init_path.c_str(), &st2) == 0)
                fprintf(dbg, "  mode=0%o size=%ld\n", st2.st_mode, (long)st2.st_size);
            fprintf(dbg, "/proc/self=%d /sys/kernel=%d /dev/null=%d /run=%d\n",
                    stat("/proc/self", &st2), stat("/sys/kernel", &st2),
                    stat("/dev/null", &st2), stat("/run", &st2));
            fprintf(dbg, "/bin/sh=%d /lib=%d /data=%d\n",
                    stat("/bin/sh", &st2), stat("/lib", &st2), stat("/data", &st2));

            // Device node verification (created by mknod from sysfs)
            fprintf(dbg, "\n--- device nodes ---\n");
            fprintf(dbg, "/dev/block/sde48=%d /dev/block/sde47=%d /dev/block/sda22=%d\n",
                    stat("/dev/block/sde48", &st2), stat("/dev/block/sde47", &st2),
                    stat("/dev/block/sda22", &st2));
            fprintf(dbg, "/dev/block/dm-1=%d /dev/block/dm-2=%d (device-mapper)\n",
                    stat("/dev/block/dm-1", &st2), stat("/dev/block/dm-2", &st2));

            // Hardware mount verification (bind-mounted pre-switch)
            fprintf(dbg, "\n--- hardware mounts (bind from Android) ---\n");
            fprintf(dbg, "/system_root=%d /system=%d /vendor=%d\n",
                    stat("/system_root", &st2), stat("/system", &st2),
                    stat("/vendor", &st2));
            fprintf(dbg, "/system_root/system=%d /system/bin=%d /vendor/bin=%d\n",
                    stat("/system_root/system", &st2), stat("/system/bin", &st2),
                    stat("/vendor/bin", &st2));
            fprintf(dbg, "/system/lib64=%d /vendor/lib64=%d\n",
                    stat("/system/lib64", &st2), stat("/vendor/lib64", &st2));
            fprintf(dbg, "/vendor/firmware_mnt=%d /vendor/dsp=%d /config=%d\n",
                    stat("/vendor/firmware_mnt", &st2), stat("/vendor/dsp", &st2),
                    stat("/config", &st2));
            fprintf(dbg, "/vendor/bt_firmware=%d /mnt/vendor/persist=%d\n",
                    stat("/vendor/bt_firmware", &st2),
                    stat("/mnt/vendor/persist", &st2));
            fprintf(dbg, "/sbin/droid-hal-init=%d\n",
                    stat("/sbin/droid-hal-init", &st2));

            // SELinux state
            {
                int enf_fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
                if (enf_fd >= 0) {
                    char buf[4] = {};
                    read(enf_fd, buf, 1);
                    close(enf_fd);
                    fprintf(dbg, "SELinux enforce=%s\n", buf);
                } else {
                    fprintf(dbg, "SELinux: no selinuxfs\n");
                }
            }

            // Dump post-switch mounts
            FILE* mfp = fopen("/proc/mounts", "re");
            if (mfp) {
                char line[512];
                fprintf(dbg, "\n--- post-switch /proc/mounts ---\n");
                while (fgets(line, sizeof(line), mfp))
                    fputs(line, dbg);
                fclose(mfp);
            }
            fflush(dbg);
            fclose(dbg);
        }
    }

    // 12. execv into distro init — replaces PID 1
    // For shell scripts (SailfishOS preinit): pass no extra args
    // For ELF binaries (systemd): pass --log-level=debug --log-target=kmsg
    LOG(INFO) << "HybridOS: exec " << init_path << " -- handing off PID 1 to " << distro;
    {
        unsigned char hdr[2] = {0};
        int hfd = open(init_path.c_str(), O_RDONLY | O_CLOEXEC);
        if (hfd >= 0) { read(hfd, hdr, 2); close(hfd); }
        bool is_script = (hdr[0] == '#' && hdr[1] == '!');

        if (is_script) {
            // Shell script init (e.g., SailfishOS /sbin/preinit) — no args
            const char* argv[] = {init_path.c_str(), nullptr};
            execv(init_path.c_str(), const_cast<char**>(argv));
        } else {
            // ELF binary (systemd) — pass debug logging args
            const char* argv[] = {init_path.c_str(),
                                  "--log-level=debug", "--log-target=kmsg", nullptr};
            execv(init_path.c_str(), const_cast<char**>(argv));
        }
    }

    // execv only returns on error — append to debug log
    {
        FILE* dbg = fopen("/data/.stowaway/switch_root_debug.log", "ae");
        if (dbg) {
            fprintf(dbg, "\nexecv FAILED: %s (errno=%d)\n", strerror(errno), errno);
            fclose(dbg);
        }
    }
    PLOG(ERROR) << "HybridOS: execv(\"" << init_path << "\") failed";
}

}  // namespace init
}  // namespace android
