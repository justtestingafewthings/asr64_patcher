# asr64_patcher
Patch ASR image-signature checks on iOS 1.0/1.1.4 and 5-26, tvOS 4-26, and watchOS 1-8 binaries.

## Build
`make`

## Usage

1. Extract the binary from the ramdisk using
   [img4](https://github.com/xerub/img4lib) for IMG4 or `xpwntool` for legacy IMG1, then
   [hfsplus](https://github.com/justtestingafewthings/libdmg-hfsplus):

   ```sh
   img4 -i ramdisk.img4 -o ramdisk.raw
   hfsplus ramdisk.raw extract usr/sbin/asr asr
   ```

2. Preview the patch, then write the output:

   ```sh
   ./asr64_patcher --dry-run asr
   ./asr64_patcher asr asr_patched
   ```

3. Resign patched ASR binary where code signing is required
    - `ldid -e asr > ents.plist`
    - `ldid -Sents.plist asr_patched`
