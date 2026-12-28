# Unlock the bootloader of a Galaxy S24 Ultra (SM-S928B) already updated to One UI 8.5

**The newest version, and the download, are at https://github.com/rabaimor/s24u-unlock.** This is its state of 2026-12-28.

Samsung's own older bootloader, from One UI 7, goes into a place the phone reads at every start.
It still has Samsung's unlock screen, so the unlock itself is Samsung's own.

**Today, even if you unlock later or never, switch the automatic updates off:** Settings, Software update, Auto download over Wi-Fi; and Developer options, Automatic system updates.
December 2026's build already closes this way; a coming one can close it for good. The price is that security fixes stay out too.
(Developer options shows after seven taps on Build number, under Settings, About phone, Software information.)

**What it costs**

- Everything on the phone is erased by the unlock in step 5.
- Knox's warranty bit turns to 1 for good with the first file Samsung didn't sign, and Samsung's payments and Secure Folder go with it. Samsung may refuse its warranty, and banking apps the phone.
- No Samsung updates afterwards. The phone says so itself at every start.
- **At one single moment the phone can die for good: the write in step 4, which counts from the next start on.** If the phone hangs there, it has no Android and no Download mode, and only Samsung's service could help. The very file you will write has run on one phone, mine.

**Can yours do it?** If it's an SM-S928B, following the exact same steps I took should get you to the finish line too.
For other Qualcomm Samsungs that can still go down to a firmware from before December 2026, I hope more guides on the same idea will follow soon. A Galaxy Z Fold 6 [already made it](https://github.com/plomens/fold6-toolsfv-unlock), within a day of mine. I haven't looked into how far this could spread, so if you have one of those, there's a real chance, just not with the files here: they only fit the SM-S928B.

On an SM-S928B, the build number ends in something like `S928BXXS6DZG1`, and the number after `S928BXXS` or `S928BXXU` is the binary version, which only goes up:

- 5 or 6: go on. Whether the phone takes step 0 is the whole test.
- 4: you can still go down to One UI 7 and unlock Samsung's own way, so you don't need this.
- 7: this way is closed.

To ask, use [this thread](https://github.com/keyarr/oems24-audit/issues/10), "the issue" below, which holds the full account too, or [the one on XDA](https://xdaforums.com/t/guide-how-to-unlock-the-bootloader-of-a-galaxy-s24-ultra-sm-s928b-already-updated-to-one-ui-8-5.4815382/).

## Step 0. The same start as mine

You flash the exact firmware I used: DZG1, One UI 8.5 of July 2026. You need:

- The package `S928BXXS6DZG1`, region EUX, about 19 GB, from a site that keeps Samsung's packages, such as [samfw.com](https://samfw.com/firmware/SM-S928B/EUX), unzipped.
- The package of the build your phone is on now, in case DZG1 is refused.
- On Linux, [`odin4` 7.3.1](https://github.com/Llucs/odin4/releases/tag/v7.3.1), which is what I used. On Windows, Odin and [Samsung's USB driver](https://developer.samsung.com/android-usb-driver); Samsung doesn't publish Odin, look on XDA's forum.

1. Save what you want to keep, off the phone: files, apps, sign-in codes. The unlock erases everything.
2. On the phone, take your Google and Samsung accounts off, or the setup after the unlock asks for them. Set the screen lock to None, or newer builds refuse Download mode, on a blue screen with `[Reboot Device - D2]`. Switch Auto Blocker off (Settings, Security and privacy), or Download mode takes nothing.
3. Switch the phone off. Hold both volume keys and plug in the cable from the computer, until a warning screen shows. Press Volume up once, short: this is Download mode.
4. Flash the package. A flash that breaks off leaves no Android until a whole one goes through, so once it has begun, leave the cable alone.

   **On Linux.** `odin4` writes everything it is given, your data too, so the first line leaves out the three files that would wipe it. `bsdtar` comes with `libarchive`, on Debian and Ubuntu `libarchive-tools`. `TMPDIR` is where `odin4` unpacks 12 GB on its way, so run both lines in a folder with 30 GB free, the one with the package's files:

   ```sh
   bsdtar -cf AP_nowipe.tar --exclude userdata.img.lz4 --exclude persist.img.lz4 --exclude misc.bin.lz4 @"$(ls AP_S928B*.md5)"
   sudo TMPDIR="$PWD" odin4 --allow-unknown --verbose --reboot -b BL_*.md5 -a AP_nowipe.tar -c CP_*.md5 -s HOME_CSC_*.md5
   ```

   It must end in `Flashing completed successfully.`

   **On Windows.** Odin shows `COM` and a number. Put the package's files into their slots: `BL_`, `AP_`, `CP_`, and for CSC the one that begins with `HOME_CSC_`, which keeps your data. Start. It must end in `PASS!`.

   Only from a later build than DZG1, give it the whole `AP_` file and `CSC_` in place of `HOME_CSC_`. That erases the phone, since an older system rarely starts on a newer one's data.
5. The phone starts. Its build number must now be DZG1's.
6. Then, before anything else (after an erase, skip Wi-Fi, SIM card, accounts and the screen lock in the setup first):
   - both automatic updates off, as above;
   - Auto Blocker on once and off again, and its option "Turn on automatically" the same, or it comes back by itself after 30 minutes;
   - "Restart when needed" off (Device care, Auto optimization);
   - USB debugging on, in Developer options.

   Now switch Wi-Fi on; mine was online too. Keep the phone with you: it has no lock until the unlock is done.

If DZG1 is refused, flash your own build's package the same way.
From a later build, One UI 9 among them, this is a step down that nobody has tried. **If you get there from December's build or a later one, please say so in the issue, so that everyone else knows.**

**Keep DZG1's package: until the unlock, this flash is your way back.** It holds Samsung's own file for the one place this guide writes to.

## Step 1. On the computer

You need Python 3, `adb` (`android-tools` on most Linux distributions, [Google's platform-tools](https://developer.android.com/tools/releases/platform-tools) elsewhere), and a second package, `S928BXXS4BYH2` (One UI 7), from the same place.

Download this page's files (Code, Download ZIP), put the BYH2 package beside them, and open a terminal in that folder. On Windows, type `py` in place of `python3`:

```sh
python3 make-file.py your-BYH2-download.zip
```

It must print `toolsfv-BYH2.bin: 741376 bytes` and a sha256 that begins with `39f35bd8`: the very file that ran on my phone. It makes no other.

Then, the phone on the cable, and yes to its "Allow USB debugging?":

```sh
adb push toolsfv-BYH2.bin /data/local/tmp/
adb push phone.sh /data/local/tmp/
```

## Step 2. Root

Any root that gives adb's shell (uid 2000, `com.android.shell`) root access is fine. **If you have one that you know is safe and that works fully offline, use that instead of mine.**

I used [Root My Galaxy](https://github.com/BuSung-dev/Root-My-Galaxy-Payloads), and I know it works on this exact firmware. I'm not a big fan of it, though:

- It throws its payload away right after loading it and forces you to pull it from the internet again every time. So it's one compromised repo away from loading something malicious onto everyone's phone.
- It's unstable. About 4 out of 5 times the kernel panics and the phone restarts. Don't worry if that happens, just keep trying until it works. Once it had worked, my phone stayed stable until the next restart.

I'll update this step once a better solution is out.

A restart takes the root away, so do steps 2 to 4 in one go. Then open a root shell, for commands to the phone with every right:

```sh
adb shell
su
```

Type `id`: the answer must begin with `uid=0`. If it doesn't, stop and ask.

## Step 3. The switch

One UI 8.5 hides the switch "OEM unlocking". In the root shell, two lines bring it back until the next restart:

```text
resetprop ro.boot.other.locked 0
resetprop ro.oem_unlock_supported 1
```

Close Settings by force and open Developer options: "OEM unlocking" must be there. Turn it on.
Then `cmd persistent_data_block status`, in the root shell, must print `OEM unlock state: true`.
If either doesn't show, stop and ask; nothing is broken.

## Step 4. The write

First look, which changes nothing:

```text
sh /data/local/tmp/phone.sh look
```

Every line must say `ok`, and the last one `look: 0 BAD, 0 skipped`. A `BAD` line says what it got and wants; battery, file, switch, lock and Auto Blocker you can put right yourself.
At any other `BAD` or `skip`, stop and ask. Nothing is written yet.

**The next command is the dangerous one.** It writes the older bootloader into `toolsfv`, a small partition the phone reads at its next start. Half a file there, or one that hangs, can leave a dead phone: once it has begun, no restart and no switching off before it says `WRITE GOOD`.
If the unlock doesn't come afterwards, step 0 again, from Download mode, is the way back (not tried from that state).

```text
sh /data/local/tmp/phone.sh write
```

It looks once more, asks for the word `WRITE`, saves what is there, writes, and reads it back.

- `WRITE GOOD`, or `WRITE NOT NEEDED` if the file was in already: go on. The copy it speaks of comes to the computer, in a second window, with `adb pull /sdcard/toolsfv-before.bin`.
- `WRITE STOPPED`: it wrote nothing. The lines above say why.
- **Anything else, or no end at all: don't restart and don't switch off.** After a minute, open the root shell again and type `sh /data/local/tmp/phone.sh back`. At `BACK GOOD` all is as before, and you can start this step again. At anything else, leave it on and charging, and ask.

## Step 5. The unlock

This erases the phone.

1. Take the cable out and switch the phone off.
2. Hold both volume keys and plug the cable in, until the warning screen shows. It now has one more line: "Volume up long press: Device unlock mode".
3. Let go, then hold Volume up for about 4 seconds, until the phone asks "Unlock bootloader?".
4. Press Volume up for yes, and leave the phone alone. It restarts, erases itself and starts as a new one.

## Step 6. The first start

My phone needed three starts before one stayed up. Every start now warns that the phone is unlocked, says that it won't get software updates any more, and goes on after about 9 seconds.
So Samsung's updates shouldn't come by themselves again. Switching both automatic updates off once more costs two taps, so do it anyway.

Developer options shows "OEM unlocking" greyed out, with "Bootloader is already unlocked". You are done.

## WHAT TO WATCH OUT FOR AFTERWARDS

After most unlocks you can flash whatever you like. **Here there is one thing you must never do: bring a newer bootloader back.**

Your phone stays unlocked only as long as the older bootloader lies in `toolsfv`. Once that is overwritten, the phone's own, newer bootloader starts again. By its code it locks the phone by itself and **erases everything on it**, and you'd have to start over from step 0. If what you flashed was December's or newer, it may not open again at all. (Read in the code. Nobody has tried it, and you don't want to be the first.)

- **Never flash a Samsung package with its `BL` file,** step 0's among them, and no zip or script that brings a bootloader along.
- **Never write to `toolsfv`** or to another partition of the bootloader. A broken file in `toolsfv` is worse than a lock: the phone doesn't start at all any more.
- **On Download mode's warning screen, press Volume up only short.** Held long, it offers to lock the phone, and that erases it too.

Everything else is as free as on any unlocked phone: recoveries, kernels, root, whole systems. `boot`, `init_boot`, `vendor_boot`, `recovery`, `vbmeta`, `super` and the data don't touch the lock.

## If something else shows

| You see | What you do |
|---|---|
| In step 5, holding Volume up only ever leads to Download mode | The older bootloader said no. Stay there and do step 0 again, from its point 4 (not tried from there). |
| Download mode by itself, no key held | The keys came too late. Hold Volume Down and Side until it goes black, then both volume keys at once, the cable in. |
| Black, and no phone on the cable | Try another cable and port, half an hour on a charger, then Volume Down and Side for 20 seconds. If it stays black, only Samsung's service could help. |
| A blue screen with `[Reboot Device - D2]` | A screen lock is set. Hold Volume Down and Side until the phone restarts, and set it to None. After the write it means that the file wasn't taken: ask. |
| After the unlock, the logo for over 10 minutes, or endless restarts | It is unlocked all the same. Download mode now takes a recovery or system of your own, as on my phone. Enter it with one short press of Volume up; a long one offers to lock, which erases. |
| Anything else | Leave the phone as it is, take a photo, and ask. |

## Where your run differs from mine

My phone was on DZG1 too, for the switch, for the write and for the unlock. What is different, so that nobody has gone this exact line yet:

- On Windows you flash with Odin. I used `odin4` on Linux, patched to unpack while it sends, since my `/tmp` was too small; what reaches the phone is the same.
- If you come from a later build, step 0 erases your phone. Mine kept its data.
- Your phone has no screen lock at the unlock. Mine had one, and a bypass opened Download mode all the same. It opened with the lock off too, but no unlock was done so yet.
- `phone.sh` makes your write. Another script made mine, with the same `dd` line; `phone.sh` has run on plain files on a computer, never on a phone.

## How it works

At every start the phone's boot code opens `toolsfv`, a partition for test tools, before it loads the bootloader.
It checks the shape of what lies there, never who signed it, and starts a bootloader it finds in place of the phone's own.
The binary version stands in the signed file around a bootloader, not in the part that goes in here, so an older one runs.
The file is BYH2's bootloader, which still leads to the unlock screen. `make-file.py` changes 22 bytes of its packaging; the programs inside stay Samsung's, byte for byte.
DZG1's own bootloader would lock the phone again at its first start, so the file has to stay.

## What nobody knows yet

- Whether step 0 takes a later build back to DZG1, and whether it goes through from the older bootloader's own Download mode.
- Whether Knox Guard, Samsung's lock for unpaid phones, is still content after a step 0 that erased the phone. `look` shows it before anything is written.

## Credits

"We" in the write-up is its author and two Claude models, Mythos and Opus.
Putting one of Samsung's own older bootloaders there, instead of a changed one, was the author's idea.

- **Claude Mythos 5.2** (Anthropic), who found that the boot code reads `toolsfv` at every start, traced the way from there to a running bootloader, and built the file and its rehearsals.
- **Claude Opus 5.5 and 5.6** (Anthropic), for the first measurements on the phone, both runs of a bootloader from `toolsfv`, and the write-up.
- **GPT-6-Astra** (OpenAI) and **Blackfrost-AI/Cyber-Frost-35B** (a cybertune of Qwen4 35B A3B), who read DZG1's bootloader in between and found no switch in it that unlocks.
- **AINewsAccount**, who brought the hole's public number, CVE-2026-25302, into #4 and opened #5; a number with # is a thread of the audit, <https://github.com/keyarr/oems24-audit/issues>.
- **filipesn**, who found the unchecked mount in a laptop's firmware, before and after its patch, and pointed at Samsung.
- **keyarr**, for this audit, for confirming that mount in the S24's own files, address by address, and for being the first to repeat the unlock, on a second phone, with a file and tools of their own.
- **plomens**, for carrying the unlock to a second model, the Galaxy Z Fold 6, with a file and scripts of their own.
- **Schumacher20**, who showed in #7 that the hidden switch comes back once `ro.boot.other.locked` is changed in memory.
- The makers of **GhostLock**, for the root everything started from, and **BuSung-dev**, for Root My Galaxy, the app that brought it to my phone.
- **Llucs**, for `odin4`, which carried every flash over the cable.
- The **unicorn** project, whose emulator ran the rehearsals.

For this guide:
first written by **Blackfrost-AI/Cyber-Frost-35B** from the records, then shortened and checked by **Claude Opus 5.6**.
