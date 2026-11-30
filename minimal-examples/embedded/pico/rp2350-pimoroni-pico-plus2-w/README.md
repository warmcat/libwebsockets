# lws on the Pimoroni Pico Plus 2 W (RP2350)

lws on FreeRTOS + lwIP + cyw43, with A/B images, a flash KV store for the
settings, AP-mode wifi provisioning, and optionally signed OTA updates.  It's
headless: lws' boot flow does everything, and the USB serial logs say how
it's going.

## Building

You need

 - the pico-sdk 2.x, with its cyw43-driver, lwip, mbedtls and tinyusb
   submodules
 - Raspberry Pi's fork of the FreeRTOS kernel
   (https://github.com/raspberrypi/FreeRTOS-Kernel), which has the RP2350 port
 - an arm-none-eabi gcc
 - picotool 2.x (below), which the build uses to seal the images and make the
   partition table

Then

    export PICO_SDK_PATH=<path>/pico-sdk
    export FREERTOS_KERNEL_PATH=<path>/FreeRTOS-Kernel
    cmake -S . -B build/demo && make -C build/demo -j
    cmake -S . -B build/demo-ota -DLWS_DEMO_WITH_OTA=ON && make -C build/demo-ota -j

If the toolchain isn't on your PATH, set `PICO_TOOLCHAIN_PATH` to it, and if
picotool isn't installed system-wide, set `picotool_DIR` to its
`lib/cmake/picotool`.

`./libwebsockets` is a symlink to the lws tree this example is in: the build
builds lws from it, for FreeRTOS + lwIP, along with the firmware.

The partition layout is for the Pico Plus 2 W's 16MB flash.

## Flash layout (`partitions.json`, 16MB flash)

| partition | where | what |
|---|---|---|
| table | 0 - 8K | the partition table itself |
| 0 `A` | 8K - 4M | image slot |
| 1 `B` | 4M - 8M | image slot, A/B pair with A |
| 2 `lws-kv` | 8M - 8M+8K | lws KV store (wifi creds, settings, OTA notes), two 4K banks |
| (none) | 8M+8K - 16M | unpartitioned, free for later |

The boot ROM boots whichever of A / B holds the newer valid image.  Every
build is stamped with its build time as the version, and hashed, by
`fw-version.cmake`, so a new build always wins over the old one.  The old one
stays in the other slot.

## Build outputs (`build/demo/`, or `build/demo-ota/` with `-DLWS_DEMO_WITH_OTA=ON`)

| file | use |
|---|---|
| `lws_pt.uf2` | the partition table, load once per board |
| `lws_demo.uf2` | normal image, for loading over USB |
| `lws_demo_ota.uf2` / `.bin` | the same firmware built "try before you buy" (TBYB), the image OTA delivers: the `.bin` is what gets signed and served |

## Getting picotool (on the machine the boards plug into)

It needs to be 2.x: 1.x predates the RP2350 and has no partition support.
Distro packages are often 1.x, so check with `picotool version`.

Building it (Linux):

    sudo dnf install libusb1-devel cmake gcc-c++ git    # or: apt install libusb-1.0-0-dev cmake build-essential pkg-config git
    git clone --depth 1 -b 2.3.1 https://github.com/raspberrypi/pico-sdk
    git clone --depth 1 -b 2.3.1 https://github.com/raspberrypi/picotool
    cmake -S picotool -B picotool/build -DPICO_SDK_PATH=$PWD/pico-sdk
    make -C picotool/build -j
    sudo make -C picotool/build install
    sudo cp picotool/udev/60-picotool.rules /etc/udev/rules.d/
    sudo udevadm control --reload && sudo udevadm trigger

The pico-sdk clone is only needed to build it (no submodules), and can go
afterwards.  The udev rule lets you use it without root.  Prebuilt binaries
are also in the `raspberrypi/pico-sdk-tools` GitHub releases.

## First time on a board

On the machine with the board plugged in:

1. Hold BOOTSEL while plugging the board's USB in.
2. `picotool erase -r 0x10000000 0x11000000` wipes all 16MB of flash (once, to
   clear anything earlier builds left).  Plain `picotool erase` guesses the
   size and fails with "Cannot determine the flash size" when the flash
   already starts blank.
3. `picotool load lws_pt.uf2` writes the partition table.
4. `picotool reboot -u` restarts in BOOTSEL, so the boot ROM reads the new table.
5. `picotool load -x lws_demo.uf2` writes the image into A, and runs it.

Check with `picotool partition info`: you should see A, B and lws-kv.

Without picotool you can drag and drop instead: `lws_pt.uf2` onto the RP2350
drive, then once the drive comes back (there's no image yet, so it stays in
BOOTSEL), `lws_demo.uf2`.

## First boot: giving it wifi credentials

Nothing about the network is built in.  The boot goes the same way as on
the lhp boards, headless, with the USB serial logs as the only feedback:

1. The wifi netdev scans and joins the strongest AP it has credentials for
   (they're stored in `lws-kv`).
2. lws holds the boot at `DHCP` until the station has an address.
3. If there are no usable credentials, lws makes the board an AP of its own,
   named for the device (its hostname).  The log says
   `join <name>, then visit http://192.168.4.1/`.
4. Join that AP from a phone or laptop.  Its DHCP gives you an address, and
   every DNS name resolves to the board, so most phones pop up the settings
   as a sign-in page by themselves.
5. Pick your AP in the list and enter its passphrase.  The board stores
   that, restarts, and joins it.  If the AP accepts it, the log shows
   `ipacq` with its IPv4 (and IPv6, by SLAAC, if your network does that),
   and the system goes on to `OPERATIONAL`.  The demo page is then at
   `http://<address>/`.

Credentials that have never worked get 60s to join before it becomes an AP
anyway.  Credentials that worked before are left to keep trying, eg, through
a router reboot.

To make it forget everything it stored (there's no reset button wired up
yet), erase the KV partition from BOOTSEL: `picotool erase -p 2`.

## Updating over USB after that

`picotool load -x -f lws_demo.uf2`.  The `-f` resets a running image into
BOOTSEL over its USB serial, so you don't need the button.  The boot ROM puts
each new image in the slot that isn't the newest (`picotool partition info -m
rp2350-arm-s` shows which), so the previous image is kept and the KV store is
untouched.

To go back to the other slot, erase the one you don't want, eg
`picotool erase -p 1`; the remaining image is the only one, so it boots.

`picotool info -a` shows each slot's version, and whether an image is TBYB and
"not bought" yet.

## OTA (built with `-DLWS_DEMO_WITH_OTA=ON`)

The image checks `https://LWS_DEMO_OTA_SERVER/LWS_DEMO_OTA_PATH/rp2350-pico-plus2-w-demo/manifest.jws`
(defaults: `libwebsockets.org`, `firmware/examples/`).  To publish an update,
from a directory called `rp2350-pico-plus2-w-demo`:

    lws_ota-manifest.sh .../lws_demo_ota.bin ~/.lws_ota/<private>.jwk host:/path/

(`contrib/lws_ota-manifest.sh` in lws: it signs a manifest, gzips the image,
and copies both up.)

What happens on the device:

- lws downloads the update into the other slot, and reboots into it with a
  "flash update" boot, the only kind that boots a TBYB image.
- The new image is on trial: if it hasn't reported itself good within 300s
  (`LWS_PICO_OTA_TRIAL_SECS`), or hangs, the watchdog resets it and the old
  image boots again.
- It reports itself good once its own first update check completes, ie, it
  could join wifi, get the time, talk tls to the server and check the signed
  manifest.  That buys it (`picotool info -a` stops saying "not bought").
- A rolled-back update isn't fetched again: its timestamp was recorded.

A cheap test of the rollback, without a server: load the plain build's
`lws_demo_ota.uf2` with `picotool load -x`.  It's TBYB but has no OTA code
to report itself good, so after ~16s the boot ROM's watchdog resets it and the
previous image comes back.
