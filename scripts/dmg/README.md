# macOS DMG packaging (Linux-built)

`scripts/build-macos-dmg.sh` turns a stapled `Baluard.app` into
`dist/Baluard_<version>_aarch64.dmg` — Developer ID signed, notarized, and
stapled — without any macOS host in the loop. The release deliverable
(`scripts/build-macos-aarch64-deliverable.sh`) calls it after stapling the
app; `--skip-notarize` runs the whole pipeline minus the Apple submission
for local tests.

## Pipeline

1. Stage the volume root: the stapled `Baluard.app`, an `Applications`
   symlink, `.background/bg.tiff`, and a generated `.DS_Store`
   (window 660x400, icon 128, app at 180/200, Applications at 480/200).
   `bg.tiff` is a 1x+2x multi-representation TIFF baked once with tiffutil
   on the smoke VM; Finder draws plain PNGs 1px per point, so a bare @2x
   PNG gets cropped to its top-left quarter on Retina. Re-bake:
   `rsvg-convert -w 660 -h 368 background.svg -o 1x.png`,
   `rsvg-convert -w 1320 -h 736 background.svg -o 2x.png`, then on any Mac
   `tiffutil -cathidpicheck 1x.png 2x.png -out bg.tiff`. The art carries a
   light label band (y 530-600 @2x) because Finder always draws dark icon
   labels over picture backgrounds on Sequoia dark mode; no `.DS_Store`
   key changes that.
   `.DS_Store` bytes come from `scripts/dmg/dsstore-gen`, a standalone Rust
   helper wrapping cargo-codesign's `DsStoreBuilder` (Apache-2.0). Finder
   resolves the background alias by volume name + in-volume path, so the
   fixed volume name `Baluard` is load-bearing.
2. `xorriso -as mkisofs -hfsplus` writes an Apple Partition Map image with
   an HFS+ volume; the script cuts the `Apple_HFS` partition out (parsed
   from the APM, not a hardcoded offset).
3. `dmg build` (libdmg-hfsplus, `dmg` + `hdutil` in `~/.local/bin`) wraps
   the bare volume into a compressed UDIF (ADC).
4. `rcodesign sign`, `notary-submit` (takes the dmg directly), `notary-wait`,
   `notary-list`, `staple` — same retry patterns as the app deliverable.

The HFS+ volume battery in the script refuses to ship a volume carrying
`????` FinderInfo pairs, an unreadable catalog, a missing symlink, or a
corrupted main executable.

## The xorriso '????' problem

Stock xorriso writes HFS+ type/creator `'????'` (the classic-Mac default).
macOS surfaces that as a `com.apple.FinderInfo` xattr on every file, and
`codesign --verify --strict` rejects signed bundles carrying it
("disallowed xattr"). Upstream has the fix pending since July 2026
(`scripts/dmg/xorriso-hfsplus-zero-type.patch`, two `memset(0)` lines in
`libisofs/hfsplus.c`). Until it ships in a release, build the patched
binary once:

```sh
curl -LO https://ftp.gnu.org/gnu/xorriso/xorriso-1.5.8.tar.gz
tar xzf xorriso-1.5.8.tar.gz && cd xorriso-1.5.8
patch -p1 < "$REPO/scripts/dmg/xorriso-hfsplus-zero-type.patch"
./configure --prefix="$HOME/Apps/xorriso-patched" --disable-debug \
  --disable-libreadline --disable-x11 --disable-libacl --disable-libselinux
make -j && make install
```

Override the location with `XORRISO_BIN` when the script runs.
