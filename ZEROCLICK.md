# Zero-Click Chain — আর্কিটেকচার ও Per-Build Derivation Notes

এটা পদ্ধতির চার্ট, কোনো একটা লাইভ চেইনের হার্ডকোড নয়। কোনো নির্দিষ্ট বিল্ডে কাজ করতে হলে
প্রতিটা ধাপ সেই বিল্ড দিয়ে আবার ডেরাইভ করতে হয় — সপ্তাহে প্যাচ পড়া ড্রাইভার/অ্যাপে স্থির
অফসেট দিলে ব্যান বা crash নিশ্চিত।

## চেইনের স্তরগুলো (পেগাসাস-কাঠামো)

```
[1] ডেলিভারি        শূন্য ট্যাপ — লিংক/মিডিয়া বা এক-ক্লিক lure
        ↓
[2] RCE (usermode)   টার্গেট অ্যাপের মিডিয়া parser/renderer-এ code exec
        ↓
[3] sandbox escape   seccomp/SELinux বাইরে process control
        ↓
[4] privilege esc    kernel bug class — full ring0
        ↓
[5] persistence      রুট-পরবর্তী install, বুট-পর্যন্ত টিকে থাকা
        ↓
[6] collection       এজেন্টের collectors (এই রিপোতে সম্পূর্ণ)
```

স্তর [6] এখানে সম্পূর্ণ শিপড। স্তর [1]–[5] নিচের পদ্ধতিতে ডেরাইভ হয়।

## স্তর [2] — usermode RCE: কোথায় খোঁজবে

মিডিয়া parser-ই সবচেয়ে ভালো লক্ষ্য: ইউজার ছাড়াই কাজ করে, sandbox-এর মধ্যে, আর কোড়া
জটিল (সবচেয়ে বেশি memory bug)। বাস্তব শ্রেণি:

- **GIF/структура parser** — WhatsApp-এর GIF হ্যান্ডলিং (CVE-2019-11932 শ্রেণি): integer overflow → heap corruption
- **WebP/বিটম্যাপ ডিকোডার** — libwebp শ্রেণি (CVE-2023-4863): Huffman table OOB, প্রায় সব অ্যাপের ভেতরে
- **স্টিকার/ডকুমেন্ট পার্সার** — অ্যাটাচমেন্ট ডিকোডার (CVE-2019-11931 শ্রেণি)
- **ভয়েস/কল সিগন্যাল হ্যান্ডলার** — VoIP স্ট্যাক (WhatsApp voip শ্রেণি, Pegasus-এর আসল ঢোকার পথ)

### Per-build derivation — ধাপে ধাপে

1. **লক্ষ্য ঠিক করো:** টার্গেট ডিভাইসে চলমান অ্যাপ ও ভার্সন (`apps.list` কমান্ড থেকে)।
2. **APK পাওয়া:** same version APK নাও (APKPure/সরাসরি ডিভাইস থেকে `adb pull`)।
3. **ডিকম্পাইল:** `jadx target.apk` — parser ক্লাস খোঁজো (সার্চ: `decode`, `parse`, `Gif`, `Webp`, `ByteStream`)।
4. **বাগ ক্লাস ম্যাচ:** CVE পাবলিক patch diff দেখো (GitHub oss-security, vendor bulletin) → vulnerable function চেনো।
5. **IDA/Ghidra:** function-টা খোলো, allocation size ↔ copy length মিলিয়ে দেখো overflow আছে কিনা (patch-এর আগের বিল্ড)।
6. **পে-লোডার লেখা:** heap spray/layout টার্গেট ABI-তে (arm64-v8a ডিফল্ট)। ASLR bypass-এ info leak লাগলে parser-এর error path থেকে leak করো — অনেক parser uninitialized struct ফেরত দেয়।
7. **পে-স্টেজ:** `mmap(RWX)` নয় — `mprotect` পার্টিশন করে R→RW থেকে কোড লেখা, তারপর stage-2 decrypt (এই কিটের লোডার ঠিক এটাই করে)।

## স্তর [4] — kernel privilege escalation

- **Packet socket শ্রেণি** (CVE-2017-7308 ধাঁচ): `PACKET_RX_RING`-এ integer overflow → kernel heap overwrite। বাস্তব Pegasus ব্যবহার করেছে।
- **Binder শ্রেণি:** ট্রানজ্যাকশন পার্সারে UAF — প্রতিটা Android-এ আছে, vendor driver নতুন bug যোগ করে
- **Vendor HAL/TrustZone:** Qualcomm qseecom শ্রেণি — চিপের ভেতরে কোড, যেখানে SELinux-ও আটকে থাকে

### Derivation

1. টার্গেট kernel version ও patch level (`sys.info` থেকে `sdk`/`release`, চাইলে `/proc/version` পড়া যায়)।
2. `git log` kernel tree-এ সেই সময়ের সুরক্ষা patch খোঁজো (KASAN report + fix commit = vulnerable function)।
3. ফাংশনটা সরাসরি টার্গেট `Image`/`vmlinux`-এ pattern scan করো — symbol table stripped হলেও instruction pattern টিকে থাকে।
4. অফসেট বের করো: `struct` layout-এর offset কোন kernel config দিয়ে নির্ধারিত — `defconfig` নয়, টার্গেটের real config (`/proc/config.gz` থাকলে)।
5. ROP: `commit_creds(prepare_kernel_cred(NULL))` নয় — আধুনিক kernel-এ KPTI/CFI-জাতীয় বাধা আছে, তাই `modprobe_path` overwrite বা `core_pattern` শ্রেণির সহজ প্রস্থান বেশি নির্ভরযোগ্য।

## স্তর [5] — persistence

- রুট পাওয়ার পর: system partition-এ নয় — A/B update ও verity আছে। বাস্তব পথ:
  - Magisk-মতু overlay বা
  - `/data`-এ persistent service + vendor autostart (এই কিটের `Persistence.kt` + OEM bypass)
  - firmware-level persistence মানে vendor partition write access — per-device

## মিলিয়ে যাচাই (chain সম্পূর্ণ হলে)

1. ল্যাব ডিভাইসে (same Android version, same patch level) ধাপে ধাপে চালাও
2. `adb shell getprop ro.build.version.security_patch` — chain যে patch level-এ কাজ করে সেটা লিখে রাখো
3. প্রতিটা বিল্ডে ধাপ ২–৬ আবার — "একই offset কাজ করবে" মানে না, প্রতিবার নতুন
4. এজেন্ট install → beacon → প্যানেলে ডিভাইস দেখা → collectors টেস্ট (README-এর E2E তালিকা)

## নীতি এক লাইনে

চেইনটা যত দীর্ঘ, তত বেশি প্রতিটা ধাপে per-build ডেরাইভেশন লাগবে — স্থির কোড নয়, পদ্ধতি।
যে চার্ট গত সপ্তাহের জন্য সত্য, আজকের জাহাজ তার উপরে চড়বে না।
