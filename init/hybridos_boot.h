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

#pragma once

#include <string>

namespace android {
namespace init {

// Persist partition flag file. Contains the distro name (e.g., "sailfish").
// One-shot: cleared before handover to prevent boot loops.
constexpr const char* kHybridOSBootFlag = "/mnt/vendor/persist/hybridos_boot";

// Base directory for distro rootfs images.
constexpr const char* kStowawayBase = "/data/.stowaway";

// Check if a HybridOS boot flag exists on the persist partition.
// Returns the distro name if found, empty string otherwise.
std::string ReadHybridOSBootFlag();

// Clear the boot flag (one-shot safety -- prevents boot loops on failure).
void ClearHybridOSBootFlag();

// Wait for /data partition to be mounted and .stowaway accessible.
// Returns true if /data/.stowaway is found within timeout_secs.
// Fails fast (within 3s) if /data is mounted but FBE/ICE is detected
// (/data/unencrypted present), since CE data won't unlock at this stage.
bool WaitForData(int timeout_secs);

// Find the init binary inside a distro rootfs.
// Searches (in order): /sbin/preinit, /sbin/init, /usr/lib/systemd/systemd
// Returns the path relative to rootfs, or empty string if none found.
// The init may be an ELF binary or a shell script (e.g., SailfishOS's
// /sbin/preinit is a #!/bin/sh script). The pre-flight check in
// DoHybridOSBoot() handles both formats.
std::string FindDistroInit(const std::string& rootfs);

// Perform the full HybridOS boot into a Linux distribution.
// Follows the hybris initrd (mer-hybris/hybris-boot) flow:
//
// 1. Resolves rootfs at /data/.stowaway/<distro>/
// 2. Bind-mounts rootfs to /hybridos_target (independent mount point)
// 3. Bind-mounts /data into target/data
// 4. SwitchRoot() to move all mounts under new root
// 5. execv() into the distro's init -- replaces PID 1
//
// LXC android container setup is left to droid-hal-init inside the
// booted distro, exactly as in stock hybris.
//
// This function does NOT return on success.
// On failure, logs the error and returns (caller handles fallback).
void DoHybridOSBoot(const std::string& distro);

}  // namespace init
}  // namespace android
