#!/usr/bin/env python3
"""Patch tiann/iauth HEAD for r63 on iOS 16.5 pure arm64:
1. Pure arm64 (-arch arm64) across build.sh & build_deps.sh + -framework Security for idroid-nacd
   + redwood_fp_enroll.cpp linked into idroid-anisetted (already links MbedTLS 3.6.2).
2. idroid_nacd.mm: Zero-VM Stage 3 APNs identity minting (adapted from GIT-LINCC/nx789j-hakios-ios26
   rw_apns_crypto.h + redwood_nacd.mm, GPL-3.0-or-later):
   extracts macOS 27.0.1 (26A434) apsd from Apple CDN, executes 0x1287cc in ephemeral Unicorn ARM64,
   mints real 1-year Apple iPhone Device CA Push cert from albert.apple.com, packs RFC 7292 PKCS#12,
   installs 0600 mobile:mobile (501:501), restarts apsd; GET /v1/apns/status, POST /v1/apns/mint,
   and automatic startup mint/30-day renewal.
3. idroid_anisetted.mm:
   - PR #1 Xcode provisioning headers + zh_CN/zh-CN locale
   - Stage 4 pure open-source self-2FA GET /login_code (be64(SHA-1(otp16 || mid60)[0..7]) % 1_000_000)
   - Zero-VM FairPlay auto-enroll POST /v1/fairplay/auto_enroll & GET /v1/fairplay/enroll/status
     (redwood_fp_enroll.cpp -> commerce/machine/authorize -> keybag/SIDB -> 16B cred^0x30 ->
     POST http://127.0.0.1:6968/v1/fairplay/import).
4. auth_compat.mm:
   - All r62 purchase diagnostics + StoreKitUIService
   - iOS 16.5 APSCourier P12 identity hooks (g_is_apsd; verified ABI on live ios165_apsd)
   - Stage 4 self-2FA +[AKAppleIDCodeGenerator generateLoginCode:] & allow cmd=100 in akd
   - Automatic per-DSID FairPlay auto-enroll trigger on App Store buy/purchase when fairplayd has no key.
"""
from pathlib import Path
import sys

def rep1(text, old, new, label):
    cnt = text.count(old)
    assert cnt == 1, f"{label}: expected 1 hit, got {cnt}"
    return text.replace(old, new, 1)

def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")

    # ---- 1. build_deps.sh & build.sh ----
    for fn in ("build_deps.sh", "build.sh"):
        p = root / fn
        t = p.read_text(encoding="utf-8")
        assert "-arch arm64e" in t, f"missing -arch arm64e in {fn}"
        t = t.replace("-arch arm64e", "-arch arm64")
        if fn == "build.sh":
            t = rep1(
                t,
                '  -I"$DIR/deps/apple-auth/include" \\\n',
                '  -I"$DIR/deps/apple-auth/include" \\\n  -I"$DIR/deps/mbedtls-3.6.2/include" \\\n',
                "build.sh anisetted mbedtls include",
            )
            t = rep1(
                t,
                '  "$DIR/src/idroid_anisetted.mm" \\\n',
                '  "$DIR/src/idroid_anisetted.mm" \\\n  "$DIR/src/redwood_fp_enroll.cpp" \\\n',
                "build.sh anisetted fp_enroll",
            )
            t = rep1(
                t,
                '  -framework Foundation -lz -lpthread \\\n  "$DIR/src/idroid_nacd.mm" \\\n',
                '  -framework Foundation -framework Security -lz -lpthread \\\n  "$DIR/src/idroid_nacd.mm" \\\n',
                "build.sh nacd Security",
            )
        p.write_text(t, encoding="utf-8")
        print(f"Patched {fn}")

    # ---- 2. src/idroid_nacd.mm (Zero-VM Stage 3 APNs Minting) ----
    np = root / "src/idroid_nacd.mm"
    nt = np.read_text(encoding="utf-8")

    nt = rep1(
        nt,
        '#import <Foundation/Foundation.h>\n',
        '#import <Foundation/Foundation.h>\n#import <Security/Security.h>\n',
        "nacd Security import",
    )
    nt = rep1(
        nt,
        '#include "assets/dyld_export.h"\n',
        '#include "assets/apfs.h"\n#include "assets/dyld_export.h"\n#include "assets/sap_aea.h"\n',
        "nacd apfs/aea include",
    )
    nt = rep1(
        nt,
        '#include "sap/sap_shims.h"\n',
        '#include "rw_apns_crypto.h"\n#include "sap/sap_shims.h"\n',
        "nacd rw_apns_crypto include",
    )
    nt = rep1(
        nt,
        '#include <sys/stat.h>\n',
        '#include <sys/stat.h>\n#include <sys/sysctl.h>\n',
        "nacd sysctl include",
    )

    apns_consts = r'''
// Stage 3 Zero-VM APNs constants (macOS 27.0.1 26A434 apsd, GIT-LINCC/nx789j-hakios-ios26)
constexpr const char* kApsdImagePath =
    "/System/Library/PrivateFrameworks/ApplePushService.framework/apsd";
constexpr const char* kApsdSha256 =
    "31f8c66c156050454a3545136098aa1eeddd864f19c59672618198cdef98834f";
constexpr uint64_t kApsdSignFnOffset = 0x1287ccULL;
constexpr uint64_t kApsdLoadBase = 0x0000'0004'0000'0000ULL;
constexpr const char* kAlbertMacActivationUrl =
    "https://albert.apple.com/deviceservices/deviceActivation?device=MacOS";
constexpr const char* kApnsP12FallbackDir = "/private/var/mobile/Library/ApplePushService";
constexpr const char* kApnsP12Fallback = "/private/var/mobile/Library/ApplePushService/apns_identity.p12";
constexpr int64_t kApnsRenewMarginDays = 30;
constexpr uid_t kMobileUid = 501;
constexpr gid_t kMobileGid = 501;

const char* apns_p12_primary_path() {
  static const char* const path = idroid_jbpath("/var/db/idroid-auth/apns_identity.p12");
  return path;
}
'''
    nt = rep1(
        nt,
        'constexpr const char* kNacCertUrl = "https://setup.icloud.com/setup/qualify/cert?ver=P3.13.0";\n',
        'constexpr const char* kNacCertUrl = "https://setup.icloud.com/setup/qualify/cert?ver=P3.13.0";\n' + apns_consts,
        "nacd apns consts",
    )

    apns_helpers = r'''
bool write_file_atomic_owned(const std::string& path, const void* data, size_t len,
                             mode_t mode, uid_t uid, gid_t gid) {
  std::string tmp = path + ".tmp";
  int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, mode);
  if (fd < 0) return false;
  const uint8_t* p = static_cast<const uint8_t*>(data);
  size_t rem = len;
  while (rem > 0) {
    ssize_t w = write(fd, p, rem);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) {
      close(fd);
      unlink(tmp.c_str());
      return false;
    }
    p += w;
    rem -= static_cast<size_t>(w);
  }
  (void)fchmod(fd, mode);
  (void)fchown(fd, uid, gid);
  fsync(fd);
  close(fd);
  return rename(tmp.c_str(), path.c_str()) == 0;
}

int restart_apsd_process() {
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
  size_t sz = 0;
  if (sysctl(mib, 3, nullptr, &sz, nullptr, 0) != 0 || sz == 0) return 0;
  sz += sz / 8 + sizeof(struct kinfo_proc) * 16;
  std::vector<uint8_t> buf(sz);
  if (sysctl(mib, 3, buf.data(), &sz, nullptr, 0) != 0) return 0;
  size_t count = sz / sizeof(struct kinfo_proc);
  const auto* kp = reinterpret_cast<const struct kinfo_proc*>(buf.data());
  int killed = 0;
  for (size_t i = 0; i < count; ++i) {
    if (strcmp(kp[i].kp_proc.p_comm, "apsd") == 0 && kp[i].kp_proc.p_pid > 1) {
      if (kill(kp[i].kp_proc.p_pid, SIGTERM) == 0) ++killed;
    }
  }
  return killed;
}

bool validate_p12_with_security(const Bytes& p12_bytes, std::string_view passphrase,
                                rw_apns::X509BasicInfo& info_out, std::string* err_out = nullptr) {
  info_out = {};
  if (p12_bytes.size() < 128 || p12_bytes.size() > 65536) {
    if (err_out) *err_out = "invalid p12 size";
    return false;
  }
  @autoreleasepool {
    NSData* p12Data = [NSData dataWithBytes:p12_bytes.data() length:p12_bytes.size()];
    NSString* passStr = [[NSString alloc] initWithBytes:passphrase.data()
                                                 length:passphrase.size()
                                               encoding:NSUTF8StringEncoding];
    NSDictionary* opts = @{(__bridge id)kSecImportExportPassphrase: (passStr ?: @"")};
    CFArrayRef items = nullptr;
    OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12Data,
                                  (__bridge CFDictionaryRef)opts, &items);
    if (st != errSecSuccess || !items) {
      if (err_out) *err_out = "SecPKCS12Import failed status=" + std::to_string(static_cast<int>(st));
      return false;
    }
    bool ok = false;
    CFIndex cnt = CFArrayGetCount(items);
    for (CFIndex i = 0; i < cnt; ++i) {
      CFTypeRef elem = CFArrayGetValueAtIndex(items, i);
      if (!elem || CFGetTypeID(elem) != CFDictionaryGetTypeID()) continue;
      CFTypeRef val = CFDictionaryGetValue(static_cast<CFDictionaryRef>(elem), kSecImportItemIdentity);
      if (!val || CFGetTypeID(val) != SecIdentityGetTypeID()) continue;
      SecIdentityRef ident = const_cast<SecIdentityRef>(static_cast<const __SecIdentity*>(val));
      SecCertificateRef cert = nullptr;
      SecKeyRef pkey = nullptr;
      OSStatus c_st = SecIdentityCopyCertificate(ident, &cert);
      OSStatus k_st = SecIdentityCopyPrivateKey(ident, &pkey);
      if (c_st == errSecSuccess && cert && k_st == errSecSuccess && pkey) {
        CFDataRef cdata = SecCertificateCopyData(cert);
        if (cdata) {
          ok = rw_apns::parse_x509_basic_info(CFDataGetBytePtr(cdata),
                                              static_cast<size_t>(CFDataGetLength(cdata)), info_out);
          CFRelease(cdata);
        }
      }
      if (cert) CFRelease(cert);
      if (pkey) CFRelease(pkey);
      if (ok) break;
    }
    CFRelease(items);
    if (!ok && err_out && err_out->empty()) *err_out = "p12 missing valid identity or X.509 validity";
    return ok;
  }
}

bool sign_albert_digest_with_apsd(const Bytes& apsd_bytes,
                                  const std::array<uint8_t, 35>& digest_info,
                                  Bytes& sig_out, Bytes& chain_out, std::string* err_out) {
  sig_out.clear();
  chain_out.clear();
  try {
    sap::Image image = sap::Image::open("apsd", apsd_bytes);
    sap::GuestMachine machine;
    sap::SapShims shims;
    shims.install(machine.engine());

    constexpr uint64_t kDataBase = 0x0000'2101'0000'0000ULL;
    machine.engine().mem_map(kDataBase, 4096);
    {
      Bytes z(4096, 0);
      store_le64(z.data(), 0x1122334455667788ULL);
      machine.engine().mem_write(kDataBase, z);
    }

    constexpr uint64_t kTrapBase = 0x0000'2100'0000'0000ULL;
    machine.engine().mem_map(kTrapBase, 4096);
    {
      Bytes z(4096, 0);
      store_le32(z.data(), 0xd65f'03c0u);  // RET
      machine.engine().mem_write(kTrapBase, z);
    }

    uint64_t malloc_addr = shims.resolve("_malloc");
    uint64_t calloc_addr = shims.resolve("_calloc");
    sap::SymbolResolver resolve = [&](const std::string& name) -> uint64_t {
      if (name == "___stack_chk_guard") return kDataBase;
      if (name == "_malloc_type_malloc") return malloc_addr;
      if (name == "_malloc_type_calloc") return calloc_addr;
      try {
        uint64_t a = shims.resolve(name);
        if (a != 0) return a;
      } catch (...) {
      }
      return kTrapBase;
    };

    image.relocate(kApsdLoadBase, resolve);
    sap::EngineMemory memory(machine.engine());
    image.load(memory);

    machine.begin_call();
    uint64_t in_addr = machine.scratch(BytesView(digest_info.data(), digest_info.size()), 64);
    uint64_t sig_addr = machine.scratch({}, 0x100);
    uint8_t sl_init[4];
    store_le32(sl_init, 0x100);
    uint64_t sig_len_addr = machine.scratch(BytesView(sl_init, 4), 16);
    uint64_t chain_addr = machine.scratch({}, 0xfa0);
    uint8_t cl_init[4];
    store_le32(cl_init, 0xfa0);
    uint64_t chain_len_addr = machine.scratch(BytesView(cl_init, 4), 16);

    uint64_t fn_addr = kApsdLoadBase + kApsdSignFnOffset;
    uint64_t rc = machine.invoke(fn_addr,
                                 {in_addr, 0x23, sig_addr, sig_len_addr, chain_addr, chain_len_addr});
    if (auto fault = shims.take_fault()) {
      if (err_out) *err_out = "apsd shim fault: " + *fault;
      return false;
    }
    uint32_t sl = sap::read_u32(machine, sig_len_addr);
    uint32_t cl = sap::read_u32(machine, chain_len_addr);
    if (rc != 0 || sl == 0 || sl > 0x100 || cl == 0 || cl > 0xfa0) {
      if (err_out) {
        *err_out = "apsd FairPlay sign failed rc=" + std::to_string(static_cast<int32_t>(rc)) +
                   " sl=" + std::to_string(sl) + " cl=" + std::to_string(cl);
      }
      return false;
    }
    sig_out = machine.engine().mem_read(sig_addr, sl);
    chain_out = machine.engine().mem_read(chain_addr, cl);
    return true;
  } catch (const std::exception& e) {
    if (err_out) *err_out = std::string("apsd Unicorn exception: ") + e.what();
    return false;
  }
}
'''
    nt = rep1(
        nt,
        'bool verify_sha256(const uint8_t* data, size_t len, const char* expected_hex, char got_hex[65]) {',
        apns_helpers + '\nbool verify_sha256(const uint8_t* data, size_t len, const char* expected_hex, char got_hex[65]) {',
        "nacd apns helpers",
    )

    apns_methods = r'''
  struct ApnsStatus {
    bool present = false;
    bool valid = false;
    bool needs_renewal = true;
    bool apsd_cached = false;
    time_t not_before = 0;
    time_t not_after = 0;
    int64_t days_remaining = 0;
    std::string issuer;
    uint64_t minted_count = 0;
    std::string last_error;
  };

  struct ApnsMintResult {
    bool ok = false;
    bool minted = false;
    bool skipped = false;
    size_t p12_bytes = 0;
    time_t not_after = 0;
    int64_t days_remaining = 0;
    int64_t duration_ms = 0;
    int apsd_restarted = 0;
    std::string issuer;
    std::string error;
  };

  std::string apsd_cache_path() const { return state_dir_ + "/apsd_26A434"; }

  ApnsStatus inspect_apns_status() {
    ApnsStatus st;
    st.apsd_cached = (access(apsd_cache_path().c_str(), R_OK) == 0);
    pthread_mutex_lock(&mu_);
    st.minted_count = apns_minted_count_;
    st.last_error = apns_last_error_;
    pthread_mutex_unlock(&mu_);
    Bytes raw;
    bool found = read_file_bytes(apns_p12_primary_path(), 65536, raw) ||
                 read_file_bytes(kApnsP12Fallback, 65536, raw);
    st.present = found;
    if (!found) return st;
    rw_apns::X509BasicInfo info{};
    std::string verr;
    if (validate_p12_with_security(raw, "", info, &verr)) {
      time_t now = std::time(nullptr);
      st.valid = (info.not_after > now);
      st.not_before = info.not_before;
      st.not_after = info.not_after;
      st.days_remaining = (info.not_after > now) ? ((info.not_after - now) / 86400LL) : 0;
      st.needs_renewal = rw_apns::cert_needs_renewal(info.not_after, now, kApnsRenewMarginDays);
      st.issuer = info.issuer_cn;
    } else if (st.last_error.empty()) {
      st.last_error = verr;
    }
    return st;
  }

  NSDictionary* apns_status_dict() {
    ApnsStatus st = inspect_apns_status();
    return @{
      @"ok": @YES,
      @"present": @(st.present),
      @"valid": @(st.valid),
      @"needs_renewal": @(st.needs_renewal),
      @"apsd_cached": @(st.apsd_cached),
      @"issuer": [NSString stringWithUTF8String:st.issuer.c_str()] ?: @"",
      @"not_after": @(static_cast<long long>(st.not_after)),
      @"days_remaining": @(static_cast<long long>(st.days_remaining)),
      @"minted_count": @(st.minted_count),
      @"last_error": [NSString stringWithUTF8String:st.last_error.c_str()] ?: @"",
    };
  }

  bool load_or_fetch_apsd_locked(Bytes& buf, std::string& err_out) {
    char sha_hex[65] = {0};
    if (read_file_bytes(apsd_cache_path(), 16 * 1024 * 1024, buf) &&
        verify_sha256(buf.data(), buf.size(), kApsdSha256, sha_hex)) {
      return true;
    }
    int64_t t0 = monotonic_ms();
    uint64_t b0 = assets::detail::fetched_bytes();
    uint64_t r0 = assets::detail::range_requests();
    logf("APNS   extracting macOS 27.0.1 (26A434) apsd via HTTP Range...");
    try {
      auto restore = assets::detail::PinnedRestore::open();
      auto aea = assets::detail::AeaReader::open(restore.remote, restore.file_system);
      auto vol = assets::detail::ApfsVolume::open(aea);
      Bytes exported = vol.read_file(kApsdImagePath);
      if (!verify_sha256(exported.data(), exported.size(), kApsdSha256, sha_hex)) {
        err_out = std::string("apsd SHA-256 mismatch: ") + sha_hex;
        logf("ERROR  %s", err_out.c_str());
        return false;
      }
      int64_t elapsed = monotonic_ms() - t0;
      double dl_mb = static_cast<double>(assets::detail::fetched_bytes() - b0) / 1e6;
      uint64_t reqs = assets::detail::range_requests() - r0;
      if (write_file_atomic(apsd_cache_path(), exported.data(), exported.size())) {
        logf("APNS   cached verified apsd_26A434 (%zu B sha256=%.16s dl=%.2fMB reqs=%llu in %lldms)",
             exported.size(), sha_hex, dl_mb, static_cast<unsigned long long>(reqs),
             static_cast<long long>(elapsed));
      } else {
        logf("WARN   verified apsd_26A434 (%zu B) but cache write failed (errno=%d)",
             exported.size(), errno);
      }
      buf = std::move(exported);
      return true;
    } catch (const std::exception& e) {
      err_out = std::string("apsd extraction failed: ") + e.what();
      logf("ERROR  %s", err_out.c_str());
      return false;
    }
  }

  bool mint_apns_locked(ApnsMintResult& res) {
    if (engine_) {
      teardown_session_locked();
      engine_.reset();
    }
    Bytes apsd_buf;
    if (!load_or_fetch_apsd_locked(apsd_buf, res.error)) return false;

    @autoreleasepool {
      NSDictionary* keyAttrs = @{
        (__bridge id)kSecAttrKeyType: (__bridge id)kSecAttrKeyTypeRSA,
        (__bridge id)kSecAttrKeySizeInBits: @1024,
        (__bridge id)kSecAttrIsPermanent: @NO,
      };
      CFErrorRef cfErr = nullptr;
      SecKeyRef privKey = SecKeyCreateRandomKey((__bridge CFDictionaryRef)keyAttrs, &cfErr);
      if (!privKey) {
        res.error = "SecKeyCreateRandomKey(RSA-1024) failed";
        if (cfErr) CFRelease(cfErr);
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      SecKeyRef pubKey = SecKeyCopyPublicKey(privKey);
      CFDataRef privData = pubKey ? SecKeyCopyExternalRepresentation(privKey, &cfErr) : nullptr;
      if (cfErr) { CFRelease(cfErr); cfErr = nullptr; }
      CFDataRef pubData = (pubKey && privData) ? SecKeyCopyExternalRepresentation(pubKey, &cfErr) : nullptr;
      if (cfErr) { CFRelease(cfErr); cfErr = nullptr; }
      if (!pubKey || !privData || !pubData) {
        if (privData) CFRelease(privData);
        if (pubData) CFRelease(pubData);
        if (pubKey) CFRelease(pubKey);
        CFRelease(privKey);
        res.error = "RSA-1024 key export failed";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      rw_apns::Bytes priv_pkcs1(CFDataGetBytePtr(privData), CFDataGetBytePtr(privData) + CFDataGetLength(privData));
      rw_apns::Bytes pub_pkcs1(CFDataGetBytePtr(pubData), CFDataGetBytePtr(pubData) + CFDataGetLength(pubData));
      CFRelease(privData); CFRelease(pubData); CFRelease(pubKey);
      auto zero_priv = [&]() { rw_apns::secure_zero(priv_pkcs1.data(), priv_pkcs1.size()); };

      rw_apns::Bytes csr_info = rw_apns::build_pkcs10_csr_info_der(pub_pkcs1, "Client Push Certificate");
      NSData* csrInfoData = [NSData dataWithBytes:csr_info.data() length:csr_info.size()];
      CFDataRef csrSigData = SecKeyCreateSignature(privKey, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1,
                                                   (__bridge CFDataRef)csrInfoData, &cfErr);
      CFRelease(privKey);
      if (!csrSigData) {
        if (cfErr) CFRelease(cfErr);
        zero_priv();
        res.error = "SecKeyCreateSignature(CSR SHA-1) failed";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      rw_apns::Bytes csr_sig(CFDataGetBytePtr(csrSigData), CFDataGetBytePtr(csrSigData) + CFDataGetLength(csrSigData));
      CFRelease(csrSigData);
      std::string csr_pem = rw_apns::build_pkcs10_csr_pem(csr_info, csr_sig);

      SyntheticIdentity ident = SyntheticIdentity::load_from_state_dir(state_dir_);
      NSString* actRand = [[NSUUID UUID] UUIDString];
      NSString* udidStr = [NSString stringWithUTF8String:ident.platform_uuid.c_str()] ?: [[NSUUID UUID] UUIDString];
      NSString* serialStr = [NSString stringWithUTF8String:ident.serial_number.c_str()] ?: @"C02ZJ123MD";
      NSString* prodType = [NSString stringWithUTF8String:ident.hw_model.c_str()] ?: @"Mac14,2";
      NSData* csrPemData = [NSData dataWithBytes:csr_pem.data() length:csr_pem.size()];

      NSDictionary* actDict = @{
        @"ActivationRandomness": actRand,
        @"ActivationState": @"Unactivated",
        @"BuildVersion": @"26A434",
        @"DeviceCertRequest": csrPemData,
        @"DeviceClass": @"MacOS",
        @"ProductType": prodType,
        @"ProductVersion": @"27.0.1",
        @"SerialNumber": serialStr,
        @"UniqueDeviceID": udidStr,
      };
      NSData* actXmlData = [NSPropertyListSerialization dataWithPropertyList:actDict
                                                                      format:NSPropertyListXMLFormat_v1_0
                                                                     options:0 error:nil];
      if (!actXmlData || actXmlData.length == 0) {
        zero_priv();
        res.error = "ActivationInfoXML serialization failed";
        return false;
      }

      auto digest_info = rw_apns::build_sha1_digest_info(
          static_cast<const uint8_t*>(actXmlData.bytes), actXmlData.length);
      Bytes fp_sig, fp_chain;
      if (!sign_albert_digest_with_apsd(apsd_buf, digest_info, fp_sig, fp_chain, &res.error)) {
        zero_priv();
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }

      NSDictionary* outerDict = @{
        @"ActivationInfoComplete": @YES,
        @"ActivationInfoXML": actXmlData,
        @"FairPlayCertChain": [NSData dataWithBytes:fp_chain.data() length:fp_chain.size()],
        @"FairPlaySignature": [NSData dataWithBytes:fp_sig.data() length:fp_sig.size()],
      };
      NSData* outerXmlData = [NSPropertyListSerialization dataWithPropertyList:outerDict
                                                                        format:NSPropertyListXMLFormat_v1_0
                                                                       options:0 error:nil];
      if (!outerXmlData || outerXmlData.length == 0) {
        zero_priv();
        res.error = "outer plist serialization failed";
        return false;
      }
      std::string_view outer_sv(static_cast<const char*>(outerXmlData.bytes), outerXmlData.length);
      std::string form_body = "activation-info=" + rw_apns::url_encode_form_value(outer_sv);

      http::Response resp;
      try {
        http::Request req;
        req.method = "POST";
        req.url = kAlbertMacActivationUrl;
        req.headers.set("Content-Type", "application/x-www-form-urlencoded");
        req.body = Bytes(form_body.begin(), form_body.end());
        resp = http::send(req, 2 * 1024 * 1024);
      } catch (const std::exception& e) {
        zero_priv();
        res.error = std::string("albert POST exception: ") + e.what();
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      if (resp.status != 200 || resp.body.empty()) {
        zero_priv();
        res.error = "albert HTTP " + std::to_string(resp.status);
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      std::string plist_xml;
      std::string_view resp_sv(reinterpret_cast<const char*>(resp.body.data()), resp.body.size());
      if (!rw_apns::extract_plist_from_albert_xml(resp_sv, plist_xml)) {
        zero_priv();
        res.error = "albert response missing <plist>";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      NSData* plData = [NSData dataWithBytes:plist_xml.data() length:plist_xml.size()];
      id plObj = [NSPropertyListSerialization propertyListWithData:plData
                                                           options:NSPropertyListImmutable
                                                            format:nullptr error:nil];
      NSDictionary* root = [plObj isKindOfClass:[NSDictionary class]] ? (NSDictionary*)plObj : nil;
      NSDictionary* da = [root[@"device-activation"] isKindOfClass:[NSDictionary class]] ? root[@"device-activation"] : root;
      NSDictionary* ar = [da[@"activation-record"] isKindOfClass:[NSDictionary class]] ? da[@"activation-record"] : da;
      NSData* devCertData = [ar[@"DeviceCertificate"] isKindOfClass:[NSData class]] ? ar[@"DeviceCertificate"] : nil;
      if (!devCertData || devCertData.length < 200) {
        zero_priv();
        res.error = "albert returned empty DeviceCertificate";
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      rw_apns::Bytes cert_der;
      std::string_view cert_sv(static_cast<const char*>(devCertData.bytes), devCertData.length);
      if (cert_sv.find("-----BEGIN CERTIFICATE-----") != std::string_view::npos) {
        if (!rw_apns::pem_decode(cert_sv, "CERTIFICATE", cert_der)) {
          zero_priv();
          res.error = "DeviceCertificate PEM decode failed";
          return false;
        }
      } else {
        const uint8_t* p = static_cast<const uint8_t*>(devCertData.bytes);
        cert_der.assign(p, p + devCertData.length);
      }
      rw_apns::Bytes p12;
      bool packed = rw_apns::build_pkcs12_legacy_3des_sha1(cert_der, priv_pkcs1, "", "Apple Push Services", p12);
      zero_priv();
      if (!packed || p12.empty()) {
        res.error = "PKCS#12 encoding failed";
        return false;
      }
      rw_apns::X509BasicInfo info{};
      if (!validate_p12_with_security(p12, "", info, &res.error)) {
        logf("ERROR  APNS self-verify failed: %s", res.error.c_str());
        return false;
      }
      if (mkdir(kApnsP12FallbackDir, 0755) == 0) {
        (void)chown(kApnsP12FallbackDir, kMobileUid, kMobileGid);
      }
      bool ok1 = write_file_atomic_owned(apns_p12_primary_path(), p12.data(), p12.size(),
                                         0600, kMobileUid, kMobileGid);
      bool ok2 = write_file_atomic_owned(kApnsP12Fallback, p12.data(), p12.size(),
                                         0600, kMobileUid, kMobileGid);
      rw_apns::secure_zero(p12.data(), p12.size());
      if (!ok1 && !ok2) {
        res.error = "failed to write apns_identity.p12 errno=" + std::to_string(errno);
        logf("ERROR  APNS %s", res.error.c_str());
        return false;
      }
      int restarted = restart_apsd_process();
      time_t now = std::time(nullptr);
      res.ok = true;
      res.minted = true;
      res.p12_bytes = p12.size();
      res.issuer = info.issuer_cn;
      res.not_after = info.not_after;
      res.days_remaining = (info.not_after > now) ? ((info.not_after - now) / 86400LL) : 0;
      res.apsd_restarted = restarted;
      logf("APNS   zero-VM identity minted OK (p12=%zu B issuer='%s' days=%lld apsd_restarted=%d)",
           res.p12_bytes, res.issuer.c_str(), static_cast<long long>(res.days_remaining), restarted);
      return true;
    }
  }

  bool ensure_apns_identity(bool force, ApnsMintResult& res) {
    res = {};
    int64_t t0 = monotonic_ms();
    if (!force) {
      ApnsStatus cur = inspect_apns_status();
      if (cur.valid && !cur.needs_renewal) {
        res.ok = true;
        res.skipped = true;
        res.issuer = cur.issuer;
        res.not_after = cur.not_after;
        res.days_remaining = cur.days_remaining;
        res.duration_ms = monotonic_ms() - t0;
        return true;
      }
    }
    pthread_mutex_lock(&mu_);
    bool ok = mint_apns_locked(res);
    if (ok) {
      ++apns_minted_count_;
      apns_last_error_.clear();
    } else {
      apns_last_error_ = res.error;
    }
    pthread_mutex_unlock(&mu_);
    res.duration_ms = monotonic_ms() - t0;
    return ok;
  }
'''
    nt = rep1(
        nt,
        '  bool sign_locked(const uint8_t* data, size_t len, Bytes& sig_out, std::string* err_out) {\n',
        ' public:\n' + apns_methods + '\n private:\n  bool sign_locked(const uint8_t* data, size_t len, Bytes& sig_out, std::string* err_out) {\n',
        "nacd apns methods",
    )
    nt = rep1(
        nt,
        '  uint64_t signed_count_ = 0;\n};',
        '  uint64_t signed_count_ = 0;\n  uint64_t apns_minted_count_ = 0;\n  std::string apns_last_error_;\n};',
        "nacd apns fields",
    )
    nt = rep1(
        nt,
        '    if (method == "GET" && (path == "/health" || path == "/absinthe-healthz")) {\n      write_json(fd, 200, "OK", g_daemon->health());\n',
        '    if (method == "GET" && (path == "/health" || path == "/absinthe-healthz")) {\n'
        '      NSMutableDictionary* h = [g_daemon->health() mutableCopy];\n'
        '      auto ast = g_daemon->inspect_apns_status();\n'
        '      h[@"apns_ready"] = @(ast.valid);\n'
        '      h[@"apsd_cached"] = @(ast.apsd_cached);\n'
        '      h[@"apns_days_remaining"] = @(static_cast<long long>(ast.days_remaining));\n'
        '      write_json(fd, 200, "OK", h);\n'
        '    } else if (method == "GET" && path == "/v1/apns/status") {\n'
        '      write_json(fd, 200, "OK", g_daemon->apns_status_dict());\n'
        '    } else if (method == "POST" && path == "/v1/apns/mint") {\n'
        '      bool force = (target.find("force=1") != std::string::npos);\n'
        '      NacDaemon::ApnsMintResult res;\n'
        '      if (g_daemon->ensure_apns_identity(force, res)) {\n'
        '        write_json(fd, 200, "OK", @{\n'
        '          @"ok": @YES, @"minted": @(res.minted), @"skipped": @(res.skipped),\n'
        '          @"p12_bytes": @(res.p12_bytes), @"issuer": [NSString stringWithUTF8String:res.issuer.c_str()] ?: @"",\n'
        '          @"days_remaining": @(static_cast<long long>(res.days_remaining)),\n'
        '          @"duration_ms": @(static_cast<long long>(res.duration_ms)),\n'
        '          @"apsd_restarted": @(res.apsd_restarted),\n'
        '        });\n'
        '      } else {\n'
        '        write_json(fd, 503, "Service Unavailable", @{\n'
        '          @"ok": @NO, @"error": [NSString stringWithUTF8String:res.error.c_str()] ?: @"mint_failed",\n'
        '          @"duration_ms": @(static_cast<long long>(res.duration_ms)),\n'
        '        });\n'
        '      }\n',
        "nacd apns routes",
    )
    nt = rep1(
        nt,
        '    bool fetch_only = false;\n',
        '    bool fetch_only = false;\n    bool mint_apns = false;\n    bool force_apns = false;\n    bool apns_status_cli = false;\n',
        "nacd cli flags",
    )
    nt = rep1(
        nt,
        '      } else if (strcmp(argv[i], "--fetch-only") == 0) {\n        fetch_only = true;\n      }\n',
        '      } else if (strcmp(argv[i], "--fetch-only") == 0) {\n        fetch_only = true;\n'
        '      } else if (strcmp(argv[i], "--mint-apns") == 0) {\n        mint_apns = true;\n'
        '      } else if (strcmp(argv[i], "--force") == 0) {\n        force_apns = true;\n'
        '      } else if (strcmp(argv[i], "--apns-status") == 0) {\n        apns_status_cli = true;\n      }\n',
        "nacd cli parse",
    )
    nt = rep1(
        nt,
        '    if (fetch_only) {\n      return daemon.ensure_image_cached() ? 0 : 1;\n    }\n',
        '    if (fetch_only) {\n      return daemon.ensure_image_cached() ? 0 : 1;\n    }\n'
        '    if (apns_status_cli) {\n'
        '      NSData* jd = [NSJSONSerialization dataWithJSONObject:daemon.apns_status_dict() options:0 error:nil];\n'
        '      if (jd) { fwrite(jd.bytes, 1, jd.length, stdout); fputc(\'\\n\', stdout); }\n'
        '      return 0;\n'
        '    }\n'
        '    if (mint_apns) {\n'
        '      NacDaemon::ApnsMintResult res;\n'
        '      bool ok = daemon.ensure_apns_identity(force_apns, res);\n'
        '      printf("APNS_MINT ok=%d minted=%d skipped=%d issuer=%s days=%lld err=%s\\n",\n'
        '             ok ? 1 : 0, res.minted ? 1 : 0, res.skipped ? 1 : 0,\n'
        '             res.issuer.c_str(), (long long)res.days_remaining, res.error.c_str());\n'
        '      return ok ? 0 : 1;\n'
        '    }\n',
        "nacd cli exec",
    )
    nt = rep1(
        nt,
        '              (void)g_daemon->ensure_image_cached();\n',
        '              (void)g_daemon->ensure_image_cached();\n'
        '              static const unsigned kBackoff[] = {0u, 10u, 30u, 60u};\n'
        '              for (unsigned d : kBackoff) {\n'
        '                if (g_stop.load()) break;\n'
        '                if (d) sleep(d);\n'
        '                NacDaemon::ApnsMintResult ares;\n'
        '                if (g_daemon->ensure_apns_identity(false, ares)) break;\n'
        '              }\n',
        "nacd startup apns",
    )
    np.write_text(nt, encoding="utf-8")
    print("Patched src/idroid_nacd.mm")

    # ---- 3. src/idroid_anisetted.mm (PR #1 + zh_CN + /login_code + /v1/fairplay/auto_enroll) ----
    ap = root / "src/idroid_anisetted.mm"
    at = ap.read_text(encoding="utf-8")

    at = rep1(
        at,
        '#include "daemon_setup.h"\n',
        '#include "daemon_setup.h"\n#include "redwood_fp_enroll.h"\n#include <set>\n',
        "ani fp_enroll include",
    )

    old_hdrs = (
        '      @"User-Agent": [NSString stringWithUTF8String:kProvUserAgent],\n'
        '      @"Content-Type": @"application/x-www-form-urlencoded",\n'
        '      @"X-Mme-Device-Id": [NSString stringWithUTF8String:device_id_.c_str()],\n'
        '      @"X-Apple-I-MD-LU": [NSString stringWithUTF8String:local_user_hash_.c_str()],\n'
        '      @"X-MMe-Client-Info": [NSString stringWithUTF8String:kClientInfoGsa],\n'
        '      @"X-Apple-Client-App-Name": @"Setup",\n'
    )
    new_hdrs = (
        '      @"User-Agent": [NSString stringWithUTF8String:kProvUserAgent],\n'
        '      @"Content-Type": @"application/x-www-form-urlencoded",\n'
        '      @"Accept": @"text/x-xml-plist",\n'
        '      @"X-Mme-Device-Id": [NSString stringWithUTF8String:device_id_.c_str()],\n'
        '      @"X-Apple-I-MD-LU": [NSString stringWithUTF8String:local_user_hash_.c_str()],\n'
        '      @"X-MMe-Client-Info": [NSString stringWithUTF8String:kClientInfoGsa],\n'
        '      @"X-Apple-Client-App-Name": @"Xcode",\n'
        '      @"X-Apple-I-Client-Bundle-Id": @"com.apple.dt.Xcode",\n'
        '      @"X-Apple-App-Info": @"com.apple.gs.xcode.auth",\n'
        '      @"X-Xcode-Version": @"27.0 (27A5218g)",\n'
        '      @"X-Apple-I-SRL-NO": [NSString stringWithUTF8String:serial_number_.c_str()],\n'
    )
    at = rep1(at, old_hdrs, new_hdrs, "ani PR#1 headers")
    assert at.count('@"X-Apple-Locale": @"en_US"') == 2
    assert at.count('@"Accept-Language": @"en-US"') == 1
    assert at.count('@"Accept-Language": @"en"') == 5
    at = at.replace('@"X-Apple-Locale": @"en_US"', '@"X-Apple-Locale": @"zh_CN"')
    at = at.replace('@"Accept-Language": @"en-US"', '@"Accept-Language": @"zh-CN"')
    at = at.replace('@"Accept-Language": @"en"', '@"Accept-Language": @"zh-CN"')

    self2fa_and_enroll_helpers = r'''
static inline uint32_t ani_rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32u - n)); }

static void ani_sha1_compress(uint32_t h[5], const uint8_t block[64]) {
  uint32_t w[80];
  for (size_t i = 0; i < 16; ++i) {
    w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
           ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
  }
  for (size_t i = 16; i < 80; ++i) {
    w[i] = ani_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);
  }
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
  for (size_t i = 0; i < 80; ++i) {
    uint32_t f, k;
    if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
    else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
    else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
    else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
    uint32_t tmp = ani_rotl32(a, 5u) + f + e + k + w[i];
    e = d; d = c; c = ani_rotl32(b, 30u); b = a; a = tmp;
  }
  h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
  rw_fp_enroll::secure_zero(w, sizeof(w));
}

// Clean-room ADIGenerateOTPCode (GIT-LINCC/nx789j-hakios-ios26):
//   code = be64(SHA-1(otp16 || mid60)[0..7]) % 1_000_000
static bool ani_derive_login_code(const uint8_t otp16[16], const uint8_t mid60[60], uint32_t* out_code) {
  if (!otp16 || !mid60 || !out_code) return false;
  uint8_t blk0[64], blk1[64];
  memcpy(blk0, otp16, 16);
  memcpy(blk0 + 16, mid60, 48);
  memset(blk1, 0, sizeof(blk1));
  memcpy(blk1, mid60 + 48, 12);
  blk1[12] = 0x80u;
  blk1[62] = 0x02u;
  blk1[63] = 0x60u;
  uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
  ani_sha1_compress(h, blk0);
  ani_sha1_compress(h, blk1);
  uint64_t v = ((uint64_t)h[0] << 32) | (uint64_t)h[1];
  *out_code = static_cast<uint32_t>(v % 1000000ULL);
  rw_fp_enroll::secure_zero(blk0, sizeof(blk0));
  rw_fp_enroll::secure_zero(blk1, sizeof(blk1));
  rw_fp_enroll::secure_zero(h, sizeof(h));
  return true;
}

static bool ani_import_cred_to_fairplayd(const uint8_t cred16[16]) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return false;
  struct timeval tv{5, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  struct sockaddr_in sin{};
  sin.sin_family = AF_INET;
  sin.sin_port = htons(6968);
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (connect(fd, reinterpret_cast<struct sockaddr*>(&sin), sizeof(sin)) != 0) {
    close(fd);
    return false;
  }
  const char* req =
      "POST /v1/fairplay/import HTTP/1.1\r\n"
      "Host: 127.0.0.1:6968\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Length: 16\r\n"
      "Connection: close\r\n\r\n";
  if (write(fd, req, strlen(req)) <= 0 || write(fd, cred16, 16) != 16) {
    close(fd);
    return false;
  }
  char resp[512];
  ssize_t r = read(fd, resp, sizeof(resp) - 1);
  close(fd);
  if (r <= 0) return false;
  resp[r] = '\0';
  return (strstr(resp, " 200 ") != nullptr || strstr(resp, " 201 ") != nullptr);
}

static bool ani_contains_ci(const std::string& hay, const char* needle) {
  if (!needle || !needle[0]) return false;
  size_t nlen = strlen(needle);
  if (hay.size() < nlen) return false;
  for (size_t i = 0; i + nlen <= hay.size(); ++i) {
    if (strncasecmp(hay.c_str() + i, needle, nlen) == 0) return true;
  }
  return false;
}
'''
    at = rep1(
        at,
        '  NSDictionary* get_gsa_anisette(bool force_reprovision, std::string* err_out) {\n',
        '  std::string get_login_code_json() {\n'
        '    std::lock_guard<std::mutex> lk(mu_);\n'
        '    if (!gsa_profile_) {\n'
        '      std::string err;\n'
        '      if (!provision_gsa_locked(&err) || !gsa_profile_) return {};\n'
        '    }\n'
        '    try {\n'
        '      int64_t now = static_cast<int64_t>(time(nullptr));\n'
        '      if (now < 0) now = 0;\n'
        '      uint32_t ctr = apple_auth::time_counter(now);\n'
        '      uint32_t ttl = static_cast<uint32_t>(30LL - (now % 30LL));\n'
        '      apple_auth::Block otp16 = gsa_profile_->otp(ctr);\n'
        '      apple_auth::MachineId mid60 = gsa_profile_->machine_id();\n'
        '      uint32_t code = 0;\n'
        '      bool ok = ani_derive_login_code(otp16.data(), mid60.data(), &code);\n'
        '      rw_fp_enroll::secure_zero(otp16.data(), otp16.size());\n'
        '      if (!ok) return {};\n'
        '      char buf[128];\n'
        '      snprintf(buf, sizeof(buf), "{\\"code\\":%u,\\"counter\\":%u,\\"ttl\\":%u}", code, ctr, ttl);\n'
        '      return std::string(buf);\n'
        '    } catch (const std::exception& e) {\n'
        '      logf("ERROR  login_code: %s", e.what());\n'
        '      return {};\n'
        '    }\n'
        '  }\n\n'
        '  NSDictionary* fp_enroll_status() {\n'
        '    std::lock_guard<std::mutex> lk(fp_mu_);\n'
        '    return @{\n'
        '      @"ok": @YES,\n'
        '      @"status": [NSString stringWithUTF8String:fp_last_status_.c_str()] ?: @"idle",\n'
        '      @"error": [NSString stringWithUTF8String:fp_last_error_.c_str()] ?: @"",\n'
        '      @"keys_written": @(fp_last_keys_),\n'
        '      @"limit_reached": @(fp_limit_reached_),\n'
        '      @"enrolled_count": @(fp_enrolled_dsids_.size()),\n'
        '    };\n'
        '  }\n\n'
        '  int run_fp_auto_enroll(const std::vector<uint8_t>& body, std::string& out_json) {\n'
        '    @autoreleasepool {\n'
        '      id obj = body.empty() ? nil : [NSJSONSerialization JSONObjectWithData:\n'
        '          [NSData dataWithBytes:body.data() length:body.size()] options:0 error:nil];\n'
        '      NSDictionary* req = [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary*)obj : nil;\n'
        '      if (!req) { out_json = "{\\"status\\":\\"error\\",\\"error\\":\\"bad_json\\"}"; return 400; }\n'
        '      id dObj = req[@"dsid"];\n'
        '      uint64_t dsid = [dObj respondsToSelector:@selector(unsignedLongLongValue)] ? [dObj unsignedLongLongValue] : 0ULL;\n'
        '      NSString* xtok = [req[@"xToken"] isKindOfClass:[NSString class]] ? req[@"xToken"] : nil;\n'
        '      NSString* sf = [req[@"storefront"] isKindOfClass:[NSString class]] ? req[@"storefront"] : nil;\n'
        '      NSString* pod = [req[@"pod"] isKindOfClass:[NSString class]] ? req[@"pod"] : nil;\n'
        '      bool force = [req[@"force"] respondsToSelector:@selector(boolValue)] && [req[@"force"] boolValue];\n'
        '      if (dsid == 0 || xtok.length == 0) {\n'
        '        out_json = "{\\"status\\":\\"error\\",\\"error\\":\\"missing_dsid_or_xtoken\\"}"; return 400;\n'
        '      }\n'
        '      std::lock_guard<std::mutex> flk(fp_mu_);\n'
        '      if (fp_limit_reached_ && !force) {\n'
        '        out_json = "{\\"status\\":\\"limit_reached\\",\\"error\\":\\"max_5_computers\\"}"; return 409;\n'
        '      }\n'
        '      if (fp_enrolled_dsids_.count(dsid) && !force) {\n'
        '        out_json = "{\\"status\\":\\"skipped\\",\\"reason\\":\\"already_enrolled\\"}"; return 200;\n'
        '      }\n'
        '      int64_t now_ms = static_cast<int64_t>(time(nullptr)) * 1000LL;\n'
        '      if (!force && fp_backoff_dsid_ == dsid && now_ms < fp_backoff_until_ms_) {\n'
        '        out_json = "{\\"status\\":\\"skipped\\",\\"reason\\":\\"backoff\\"}"; return 429;\n'
        '      }\n'
        '      std::string guid_u, dev_id, lu, rinfo, gsa_mid, gsa_otp, amd_mid, amd_otp;\n'
        '      bool gsa_ok = false, store_ok = false;\n'
        '      {\n'
        '        std::lock_guard<std::mutex> lk(mu_);\n'
        '        guid_u = store_guid_; dev_id = device_id_; lu = local_user_hash_; rinfo = routing_info_;\n'
        '        std::string gerr, serr;\n'
        '        if (gsa_profile_ || provision_gsa_locked(&gerr)) {\n'
        '          uint32_t ctr = apple_auth::time_counter(static_cast<int64_t>(time(nullptr)));\n'
        '          gsa_mid = gsa_profile_->machine_id_header();\n'
        '          gsa_otp = gsa_profile_->otp_header(ctr);\n'
        '          gsa_ok = true;\n'
        '        }\n'
        '        if (store_profile_ || provision_store_locked(&serr)) {\n'
        '          uint32_t ctr = apple_auth::time_counter(static_cast<int64_t>(time(nullptr)));\n'
        '          amd_mid = store_profile_->machine_id_header();\n'
        '          amd_otp = store_profile_->otp_header(ctr);\n'
        '          store_ok = true;\n'
        '        }\n'
        '      }\n'
        '      uint8_t hw6[6] = {};\n'
        '      std::vector<uint8_t> hwb;\n'
        '      if (guid_u.size() != 12 || !from_hex(guid_u, hwb) || hwb.size() != 6) {\n'
        '        fp_last_status_ = "error"; fp_last_error_ = "invalid_store_guid";\n'
        '        out_json = "{\\"status\\":\\"error\\",\\"error\\":\\"invalid_store_guid\\"}"; return 500;\n'
        '      }\n'
        '      memcpy(hw6, hwb.data(), 6);\n'
        '      for (char& ch : guid_u) if (ch >= \'a\' && ch <= \'f\') ch = static_cast<char>(ch - 32);\n'
        '      uint8_t kbsync[rw_fp_enroll::kStoreKbsyncBytes] = {};\n'
        '      uint8_t payload[rw_fp_enroll::kSessionPayloadBytes] = {};\n'
        '      std::string kberr;\n'
        '      if (!rw_fp_enroll::derive_machine_authorize(hw6, dsid, kbsync, payload, &kberr)) {\n'
        '        rw_fp_enroll::secure_zero(hw6, sizeof(hw6));\n'
        '        fp_last_status_ = "error"; fp_last_error_ = kberr;\n'
        '        fp_backoff_dsid_ = dsid; fp_backoff_until_ms_ = now_ms + 60000LL;\n'
        '        out_json = "{\\"status\\":\\"error\\",\\"error\\":\\"kbsync_derive_failed\\"}"; return 500;\n'
        '      }\n'
        '      NSString* kbB64 = [[NSData dataWithBytes:kbsync length:sizeof(kbsync)] base64EncodedStringWithOptions:0];\n'
        '      rw_fp_enroll::secure_zero(kbsync, sizeof(kbsync));\n'
        '      std::string mname = "Mac-" + guid_u.substr(8, 4);\n'
        '      NSData* bodyPl = encode_xml_plist(@{\n'
        '        @"kbsync": kbB64 ?: @"", @"guid": [NSString stringWithUTF8String:guid_u.c_str()],\n'
        '        @"machineName": [NSString stringWithUTF8String:mname.c_str()],\n'
        '        @"ownerDsid": @(dsid), @"needDiv": @"1", @"xToken": xtok, @"reason": @"refetchApps",\n'
        '      });\n'
        '      char target_url[128];\n'
        '      unsigned long pod_n = (pod.length > 0) ? strtoul(pod.UTF8String, nullptr, 10) : 0UL;\n'
        '      if (pod_n > 0 && pod_n < 10000) snprintf(target_url, sizeof(target_url), "https://p%lu-buy.itunes.apple.com/commerce/machine/authorize", pod_n);\n'
        '      else snprintf(target_url, sizeof(target_url), "https://buy.itunes.apple.com/commerce/machine/authorize");\n'
        '      NSString* dsidStr = [NSString stringWithFormat:@"%llu", static_cast<unsigned long long>(dsid)];\n'
        '      NSMutableDictionary* hdrs = [@{\n'
        '        @"User-Agent": [NSString stringWithUTF8String:kStoreProvUserAgent],\n'
        '        @"Content-Type": @"application/x-apple-plist",\n'
        '        @"Accept-Language": @"zh-CN",\n'
        '        @"X-MMe-Client-Info": [NSString stringWithUTF8String:kClientInfoGsa],\n'
        '        @"X-FM-Dsid": dsidStr, @"X-Dsid": dsidStr, @"ICloud-DSID": dsidStr, @"X-Token": xtok,\n'
        '        @"X-Apple-I-Client-Time": [NSString stringWithUTF8String:utc_iso8601(time(nullptr)).c_str()],\n'
        '        @"X-Apple-Locale": @"zh_CN", @"X-Apple-I-TimeZone": @"UTC",\n'
        '      } mutableCopy];\n'
        '      if (!dev_id.empty()) hdrs[@"X-Mme-Device-Id"] = [NSString stringWithUTF8String:dev_id.c_str()];\n'
        '      if (!lu.empty()) hdrs[@"X-Apple-I-MD-LU"] = [NSString stringWithUTF8String:lu.c_str()];\n'
        '      hdrs[@"X-Apple-I-MD-RINFO"] = [NSString stringWithUTF8String:(rinfo.empty() ? kDefaultRinfo : rinfo.c_str())];\n'
        '      if (gsa_ok) { hdrs[@"X-Apple-I-MD"] = [NSString stringWithUTF8String:gsa_otp.c_str()]; hdrs[@"X-Apple-I-MD-M"] = [NSString stringWithUTF8String:gsa_mid.c_str()]; }\n'
        '      if (store_ok) { hdrs[@"X-Apple-AMD"] = [NSString stringWithUTF8String:amd_otp.c_str()]; hdrs[@"X-Apple-AMD-M"] = [NSString stringWithUTF8String:amd_mid.c_str()]; }\n'
        '      if (sf.length > 0 && sf.length <= 64) hdrs[@"X-Apple-Store-Front"] = sf;\n'
        '      logf("FPENR  POST %s dsid=%llu gsa=%d amd=%d", target_url, (unsigned long long)dsid, gsa_ok ? 1 : 0, store_ok ? 1 : 0);\n'
        '      long hst = 0; std::string herr;\n'
        '      NSData* resp = sync_https_request(@"POST", [NSString stringWithUTF8String:target_url], hdrs, bodyPl, &hst, &herr);\n'
        '      if (!resp || hst == 0) {\n'
        '        rw_fp_enroll::secure_zero(payload, sizeof(payload)); rw_fp_enroll::secure_zero(hw6, sizeof(hw6));\n'
        '        fp_last_status_ = "network_error"; fp_last_error_ = herr;\n'
        '        fp_backoff_dsid_ = dsid; fp_backoff_until_ms_ = now_ms + 60000LL;\n'
        '        out_json = "{\\"status\\":\\"error\\",\\"error\\":\\"apple_connect_failed\\"}"; return 502;\n'
        '      }\n'
        '      NSDictionary* fields = parse_plist_dict(resp, &herr);\n'
        '      std::string ft, msg;\n'
        '      if (fields) {\n'
        '        id fto = fields[@"failureType"];\n'
        '        if ([fto isKindOfClass:[NSString class]]) ft = [(NSString*)fto UTF8String];\n'
        '        else if ([fto isKindOfClass:[NSNumber class]]) ft = [[(NSNumber*)fto stringValue] UTF8String];\n'
        '        if ([fields[@"customerMessage"] isKindOfClass:[NSString class]]) msg = [(NSString*)fields[@"customerMessage"] UTF8String];\n'
        '      }\n'
        '      if (ft == "2015" || ft == "3005" || ft == "5002" || ani_contains_ci(msg, "5 computers") || ani_contains_ci(msg, "authorization limit")) {\n'
        '        rw_fp_enroll::secure_zero(payload, sizeof(payload)); rw_fp_enroll::secure_zero(hw6, sizeof(hw6));\n'
        '        fp_limit_reached_ = true; fp_last_status_ = "limit_reached"; fp_last_error_ = ft;\n'
        '        out_json = "{\\"status\\":\\"limit_reached\\",\\"error\\":\\"max_5_computers\\"}"; return 409;\n'
        '      }\n'
        '      NSData* kbData = (fields && [fields[@"keybag"] isKindOfClass:[NSData class]]) ? fields[@"keybag"] : nil;\n'
        '      if (hst != 200 || !ft.empty() || !kbData || kbData.length == 0) {\n'
        '        rw_fp_enroll::secure_zero(payload, sizeof(payload)); rw_fp_enroll::secure_zero(hw6, sizeof(hw6));\n'
        '        char eb[128]; snprintf(eb, sizeof(eb), "http_%ld_ft_%s_kb_%lu", hst, ft.empty() ? "none" : ft.c_str(), (unsigned long)kbData.length);\n'
        '        fp_last_status_ = "rejected"; fp_last_error_ = eb;\n'
        '        fp_backoff_dsid_ = dsid; fp_backoff_until_ms_ = now_ms + 60000LL;\n'
        '        logf("FPENR  rejected: %s", eb);\n'
        '        out_json = std::string("{\\"status\\":\\"error\\",\\"error\\":\\"") + eb + "\\"}"; return (hst == 401 ? 401 : 502);\n'
        '      }\n'
        '      rw_fp_enroll::EnrollResult eres;\n'
        '      std::string uerr;\n'
        '      bool uok = rw_fp_enroll::unwrap_keybag_to_keys(static_cast<const uint8_t*>(kbData.bytes), kbData.length, payload, hw6, dsid, eres, &uerr);\n'
        '      rw_fp_enroll::secure_zero(payload, sizeof(payload)); rw_fp_enroll::secure_zero(hw6, sizeof(hw6));\n'
        '      if (!uok || eres.keys.empty()) {\n'
        '        eres.clear(); fp_last_status_ = "unwrap_failed"; fp_last_error_ = uerr;\n'
        '        fp_backoff_dsid_ = dsid; fp_backoff_until_ms_ = now_ms + 60000LL;\n'
        '        out_json = "{\\"status\\":\\"error\\",\\"error\\":\\"unwrap_failed\\"}"; return 500;\n'
        '      }\n'
        '      size_t imported = 0;\n'
        '      for (const auto& ak : eres.keys) {\n'
        '        if (ani_import_cred_to_fairplayd(ak.credential)) ++imported;\n'
        '      }\n'
        '      uint32_t uid_done = eres.user_id;\n'
        '      eres.clear();\n'
        '      fp_last_keys_ = imported;\n'
        '      fp_last_status_ = imported > 0 ? "enrolled" : "import_failed";\n'
        '      fp_last_error_ = imported > 0 ? "" : "fairplayd_import_failed";\n'
        '      if (imported > 0) fp_enrolled_dsids_.insert(dsid);\n'
        '      logf("FPENR  OK user=%08x imported=%zu to idroid-fairplayd", uid_done, imported);\n'
        '      char okb[128]; snprintf(okb, sizeof(okb), "{\\"status\\":\\"ok\\",\\"user_id\\":\\"%08x\\",\\"imported\\":%zu}", uid_done, imported);\n'
        '      out_json = okb;\n'
        '      return imported > 0 ? 200 : 500;\n'
        '    }\n'
        '  }\n\n'
        '  NSDictionary* get_gsa_anisette(bool force_reprovision, std::string* err_out) {\n',
        "ani login_code + fp_enroll methods",
    )
    at = rep1(
        at,
        'namespace {\n',
        'namespace {\n' + self2fa_and_enroll_helpers,
        "ani helpers insert",
    )
    at = rep1(
        at,
        '  std::mutex mu_;\n',
        '  std::mutex mu_;\n'
        '  std::mutex fp_mu_;\n'
        '  std::set<uint64_t> fp_enrolled_dsids_;\n'
        '  uint64_t fp_backoff_dsid_ = 0;\n'
        '  int64_t fp_backoff_until_ms_ = 0;\n'
        '  bool fp_limit_reached_ = false;\n'
        '  size_t fp_last_keys_ = 0;\n'
        '  std::string fp_last_status_ = "idle";\n'
        '  std::string fp_last_error_;\n',
        "ani fp_mu_ fields",
    )
    at = rep1(
        at,
        '    } else if (method == "POST" && path == "/v1/configurator/acquire") {\n',
        '    } else if (method == "GET" && path == "/login_code") {\n'
        '      std::string lj = g_state->get_login_code_json();\n'
        '      if (!lj.empty()) write_http_response(fd, 200, "OK", "application/json", lj.data(), lj.size());\n'
        '      else write_json(fd, 503, "Service Unavailable", @{@"error": @"unprovisioned"});\n'
        '    } else if (method == "GET" && path == "/v1/fairplay/enroll/status") {\n'
        '      write_json(fd, 200, "OK", g_state->fp_enroll_status());\n'
        '    } else if (method == "POST" && path == "/v1/fairplay/auto_enroll") {\n'
        '      std::string ej;\n'
        '      int rc = g_state->run_fp_auto_enroll(req_body, ej);\n'
        '      write_http_response(fd, rc, rc == 200 ? "OK" : "Error", "application/json", ej.data(), ej.size());\n'
        '    } else if (method == "POST" && path == "/v1/configurator/acquire") {\n',
        "ani new routes",
    )
    # r66: avoid first-tap race when configurator_auth is already in flight
    at = rep1(
        at,
        '    ConfiguratorSession savedSess;\n'
        '    {\n'
        '      std::lock_guard<std::mutex> lk(mu_);\n'
        '      guid = store_guid_;\n'
        '      from_hex(store_guid_, hw6);\n'
        '      savedSess = cfg_session_;\n'
        '    }\n',
        '    ConfiguratorSession savedSess;\n'
        '    {\n'
        '      std::lock_guard<std::mutex> lk(mu_);\n'
        '      guid = store_guid_;\n'
        '      from_hex(store_guid_, hw6);\n'
        '      savedSess = cfg_session_;\n'
        '    }\n'
        '    if (!savedSess.valid() && cfg_auth_running_.load() > 0) {\n'
        '      logf("CFG    waiting for in-flight Configurator session before acquire...");\n'
        '      for (int wi = 0; wi < 60 && cfg_auth_running_.load() > 0; ++wi) {\n'
        '        usleep(250000);\n'
        '        std::lock_guard<std::mutex> lk(mu_);\n'
        '        if (cfg_session_.valid()) { savedSess = cfg_session_; break; }\n'
        '      }\n'
        '      if (!savedSess.valid()) {\n'
        '        std::lock_guard<std::mutex> lk(mu_);\n'
        '        savedSess = cfg_session_;\n'
        '      }\n'
        '    }\n',
        "ani wait for in-flight cfg_session",
    )
    ap.write_text(at, encoding="utf-8")
    print("Patched src/idroid_anisetted.mm")

    # ---- 4. src/auth_compat.mm ----
    cp = root / "src/auth_compat.mm"
    ct = cp.read_text(encoding="utf-8")

    # Add #import <Security/Security.h> if missing
    if "#import <Security/Security.h>" not in ct:
        ct = rep1(ct, "#import <Foundation/Foundation.h>\n",
                  "#import <Foundation/Foundation.h>\n#import <Security/Security.h>\n",
                  "auth_compat Security import")

    # Add g_is_apsd global
    ct = rep1(ct, "bool g_is_akd = false;\n", "bool g_is_akd = false;\nbool g_is_apsd = false;\n", "auth_compat g_is_apsd decl")

    # Stage 4 Self-2FA in akd (replace hook_ak_should_process_push + add hook_ak_generate_login_code)
    old_push_fn = (
        'static BOOL (*orig_ak_should_process_push)(id, SEL, id, id) = nullptr;\n'
        'static BOOL hook_ak_should_process_push(id self, SEL _cmd, id message, id account) {\n'
        '  if (g_is_akd && message && [message respondsToSelector:sel_registerName("command")]) {\n'
        '    NSUInteger cmd = ((NSUInteger (*)(id, SEL))objc_msgSend)(message, sel_registerName("command"));\n'
        '    if (cmd == 100) {\n'
        '      logf("AKAppleIDPushHelperService suppressing 2FA code-gen push cmd=100");\n'
        '      return NO;\n'
        '    }\n'
        '  }\n'
        '  return orig_ak_should_process_push ? orig_ak_should_process_push(self, _cmd, message, account) : NO;\n'
        '}\n'
    )
    new_push_fn = (
        'static bool self_2fa_enabled() {\n'
        '  return access(idroid_jbpath("/var/db/idroid-auth/disable_self_2fa"), F_OK) != 0;\n'
        '}\n'
        'static bool fetch_local_login_code(uint32_t* out_code) {\n'
        '  int st = 0;\n'
        '  std::vector<uint8_t> body;\n'
        '  if (!local_http("GET", "/login_code", nullptr, nullptr, 0, &st, body) || st != 200 || body.empty()) return false;\n'
        '  id obj = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:body.data() length:body.size()] options:0 error:nil];\n'
        '  if (![obj isKindOfClass:[NSDictionary class]]) return false;\n'
        '  id c = ((NSDictionary*)obj)[@"code"];\n'
        '  if (![c respondsToSelector:@selector(longLongValue)]) return false;\n'
        '  long long v = [c longLongValue];\n'
        '  if (v < 0 || v > 999999) return false;\n'
        '  if (out_code) *out_code = static_cast<uint32_t>(v);\n'
        '  return true;\n'
        '}\n'
        'static id (*orig_ak_gen_login_code)(id, SEL, NSError**) = nullptr;\n'
        'static id hook_ak_gen_login_code(id self, SEL _cmd, NSError** errorOut) {\n'
        '  if (g_is_akd && self_2fa_enabled()) {\n'
        '    uint32_t code = 0;\n'
        '    if (fetch_local_login_code(&code)) {\n'
        '      if (errorOut) *errorOut = nil;\n'
        '      logf("AKAppleIDCodeGenerator generateLoginCode -> local ADI OK");\n'
        '      return @(code);\n'
        '    }\n'
        '    logf("AKAppleIDCodeGenerator local /login_code unavailable, fallback orig");\n'
        '  }\n'
        '  return orig_ak_gen_login_code ? orig_ak_gen_login_code(self, _cmd, errorOut) : nil;\n'
        '}\n'
        'static BOOL (*orig_ak_should_process_push)(id, SEL, id, id) = nullptr;\n'
        'static BOOL hook_ak_should_process_push(id self, SEL _cmd, id message, id account) {\n'
        '  if (g_is_akd && message && [message respondsToSelector:sel_registerName("command")]) {\n'
        '    NSUInteger cmd = ((NSUInteger (*)(id, SEL))objc_msgSend)(message, sel_registerName("command"));\n'
        '    if (cmd == 100) {\n'
        '      if (self_2fa_enabled()) {\n'
        '        logf("AKAppleIDPushHelperService allowing 2FA code-gen push cmd=100 (self-2FA active)");\n'
        '      } else {\n'
        '        logf("AKAppleIDPushHelperService suppressing 2FA code-gen push cmd=100 (disabled)");\n'
        '        return NO;\n'
        '      }\n'
        '    }\n'
        '  }\n'
        '  return orig_ak_should_process_push ? orig_ak_should_process_push(self, _cmd, message, account) : NO;\n'
        '}\n'
    )
    ct = rep1(ct, old_push_fn, new_push_fn, "auth_compat self-2FA")
    ct = rep1(
        ct,
        '      added += hook_method("AKAppleIDPushHelperService", "_shouldProcessPushMessage:withAccount:", false, (IMP)hook_ak_should_process_push, (IMP*)&orig_ak_should_process_push);\n',
        '      added += hook_method("AKAppleIDPushHelperService", "_shouldProcessPushMessage:withAccount:", false, (IMP)hook_ak_should_process_push, (IMP*)&orig_ak_should_process_push);\n'
        '      added += hook_method("AKAppleIDCodeGenerator", "generateLoginCode:", true, (IMP)hook_ak_gen_login_code, (IMP*)&orig_ak_gen_login_code);\n',
        "auth_compat hook AKAppleIDCodeGenerator",
    )

    # r62 purchase diagnostics + StoreKitUIService + iOS 16.5 APSCourier P12 hooks + FP auto_enroll helper
    old_auth_fn = 'static id hook_ams_auth_perform(id self, SEL _cmd) {\n'
    new_auth_fn = (
        'static id hook_ams_auth_perform(id self, SEL _cmd) {\n'
        '  if (g_is_store_proc) {\n'
        '    id req = [self respondsToSelector:sel_registerName("request")]\n'
        '        ? ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("request")) : nil;\n'
        '    id opts = (req && [req respondsToSelector:sel_registerName("options")])\n'
        '        ? ((id (*)(id, SEL))objc_msgSend)(req, sel_registerName("options")) : nil;\n'
        '    NSInteger at = (opts && [opts respondsToSelector:sel_registerName("authenticationType")])\n'
        '        ? ((NSInteger (*)(id, SEL))objc_msgSend)(opts, sel_registerName("authenticationType")) : -1;\n'
        '    logf("AMSAuthenticateTask START proc=%s req=%d authType=%ld", g_proc, req != nil ? 1 : 0, (long)at);\n'
        '  }\n'
    )
    ct = rep1(ct, old_auth_fn, new_auth_fn, "auth_compat ams_auth START")

    extra_helpers = (
        'static pthread_mutex_t g_apsd_id_mu = PTHREAD_MUTEX_INITIALIZER;\n'
        'static SecIdentityRef g_apsd_identity = nullptr;\n'
        'static int64_t g_apsd_last_try_ms = 0;\n'
        'static void apsd_load_p12_locked() {\n'
        '  const char* paths[2] = {\n'
        '    idroid_jbpath("/var/db/idroid-auth/apns_identity.p12"),\n'
        '    "/private/var/mobile/Library/ApplePushService/apns_identity.p12",\n'
        '  };\n'
        '  for (const char* p : paths) {\n'
        '    NSData* d = [NSData dataWithContentsOfFile:[NSString stringWithUTF8String:p]];\n'
        '    if (!d || d.length < 128) continue;\n'
        '    CFArrayRef items = nullptr;\n'
        '    NSDictionary* opts = @{(__bridge id)kSecImportExportPassphrase: @""};\n'
        '    if (SecPKCS12Import((__bridge CFDataRef)d, (__bridge CFDictionaryRef)opts, &items) != errSecSuccess || !items) continue;\n'
        '    for (CFIndex i = 0; i < CFArrayGetCount(items); ++i) {\n'
        '      CFTypeRef el = CFArrayGetValueAtIndex(items, i);\n'
        '      if (!el || CFGetTypeID(el) != CFDictionaryGetTypeID()) continue;\n'
        '      CFTypeRef val = CFDictionaryGetValue(static_cast<CFDictionaryRef>(el), kSecImportItemIdentity);\n'
        '      if (val && CFGetTypeID(val) == SecIdentityGetTypeID()) {\n'
        '        g_apsd_identity = (SecIdentityRef)CFRetain(val);\n'
        '        logf("APSD loaded standalone P12 identity from %s (%lu B)", p, (unsigned long)d.length);\n'
        '        CFRelease(items);\n'
        '        return;\n'
        '      }\n'
        '    }\n'
        '    CFRelease(items);\n'
        '  }\n'
        '}\n'
        'static SecIdentityRef apsd_copy_cached_identity() {\n'
        '  if (!g_is_apsd) return nullptr;\n'
        '  pthread_mutex_lock(&g_apsd_id_mu);\n'
        '  if (!g_apsd_identity) {\n'
        '    int64_t now = monotonic_ms();\n'
        '    if (g_apsd_last_try_ms == 0 || (now - g_apsd_last_try_ms) > 15000LL) {\n'
        '      g_apsd_last_try_ms = now;\n'
        '      apsd_load_p12_locked();\n'
        '    }\n'
        '  }\n'
        '  SecIdentityRef out = g_apsd_identity ? (SecIdentityRef)CFRetain(g_apsd_identity) : nullptr;\n'
        '  pthread_mutex_unlock(&g_apsd_id_mu);\n'
        '  return out;\n'
        '}\n'
        'static void (*orig_aps_copy_id)(id, SEL, SecIdentityRef*) = nullptr;\n'
        'static void hook_aps_copy_id(id self, SEL _cmd, SecIdentityRef* outIdentity) {\n'
        '  SecIdentityRef idr = apsd_copy_cached_identity();\n'
        '  if (idr) {\n'
        '    if (outIdentity) *outIdentity = idr; else CFRelease(idr);\n'
        '    static std::atomic<uint32_t> s_cnt{0};\n'
        '    if (s_cnt.fetch_add(1, std::memory_order_relaxed) < 5) logf("APSCourier _copyClientIdentityFromKeychain: served P12");\n'
        '    return;\n'
        '  }\n'
        '  if (orig_aps_copy_id) orig_aps_copy_id(self, _cmd, outIdentity);\n'
        '}\n'
        'static SecIdentityRef (*orig_aps_get_id)(id, SEL) = nullptr;\n'
        'static SecIdentityRef hook_aps_get_id(id self, SEL _cmd) {\n'
        '  SecIdentityRef idr = apsd_copy_cached_identity();\n'
        '  if (idr) { CFAutorelease(idr); return idr; }\n'
        '  return orig_aps_get_id ? orig_aps_get_id(self, _cmd) : nullptr;\n'
        '}\n'
        'static BOOL (*orig_aps_has_id)(id, SEL) = nullptr;\n'
        'static BOOL hook_aps_has_id(id self, SEL _cmd) {\n'
        '  SecIdentityRef idr = apsd_copy_cached_identity();\n'
        '  if (idr) { CFRelease(idr); return YES; }\n'
        '  return orig_aps_has_id ? orig_aps_has_id(self, _cmd) : NO;\n'
        '}\n'
        'static BOOL (*orig_aps_del_has_id)(id, SEL, id) = nullptr;\n'
        'static BOOL hook_aps_del_has_id(id self, SEL _cmd, id del) {\n'
        '  SecIdentityRef idr = apsd_copy_cached_identity();\n'
        '  if (idr) { CFRelease(idr); return YES; }\n'
        '  return orig_aps_del_has_id ? orig_aps_del_has_id(self, _cmd, del) : NO;\n'
        '}\n'
        'static void (*orig_aps_del_id)(id, SEL) = nullptr;\n'
        'static void hook_aps_del_id(id self, SEL _cmd) {\n'
        '  SecIdentityRef idr = apsd_copy_cached_identity();\n'
        '  if (idr) { CFRelease(idr); logf("APSCourier blocked _deleteClientIdentityRequestingReplacement (P12 active)"); return; }\n'
        '  if (orig_aps_del_id) orig_aps_del_id(self, _cmd);\n'
        '}\n'
        'static void (*orig_aps_inv_id)(id, SEL) = nullptr;\n'
        'static void hook_aps_inv_id(id self, SEL _cmd) {\n'
        '  SecIdentityRef idr = apsd_copy_cached_identity();\n'
        '  if (idr) { CFRelease(idr); logf("APSCourier blocked _processInvalidIdentity (P12 active)"); return; }\n'
        '  if (orig_aps_inv_id) orig_aps_inv_id(self, _cmd);\n'
        '}\n'
        'static std::atomic<uint64_t> g_fp_auto_enroll_last_dsid{0};\n'
        'static void maybe_trigger_fp_auto_enroll(uint64_t dsid, NSString* xtok, NSString* sf, NSString* host) {\n'
        '  if (dsid == 0 || xtok.length == 0) return;\n'
        '  uint64_t expected = 0;\n'
        '  if (g_fp_auto_enroll_last_dsid.load(std::memory_order_acquire) == dsid) return;\n'
        '  if (!g_fp_auto_enroll_last_dsid.compare_exchange_strong(expected, dsid) && expected == dsid) return;\n'
        '  NSString* xtCopy = [xtok copy]; NSString* sfCopy = [sf copy]; NSString* hCopy = [host copy];\n'
        '  dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{\n'
        '    @autoreleasepool {\n'
        '      int st = 0; std::vector<uint8_t> sr;\n'
        '      if (local_http_port(kFairplayPort, "GET", "/v1/fairplay/status", nullptr, nullptr, 0, &st, sr) && st == 200) {\n'
        '        id obj = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:sr.data() length:sr.size()] options:0 error:nil];\n'
        '        if ([obj isKindOfClass:[NSDictionary class]] && [((NSDictionary*)obj)[@"available"] boolValue]) return;\n'
        '      }\n'
        '      NSMutableDictionary* body = [@{@"dsid": @(dsid), @"xToken": xtCopy} mutableCopy];\n'
        '      if (sfCopy.length) body[@"storefront"] = sfCopy;\n'
        '      if (hCopy.length && [hCopy hasPrefix:@"p"]) {\n'
        '        NSRange dash = [hCopy rangeOfString:@"-"];\n'
        '        if (dash.location > 1 && dash.location != NSNotFound) body[@"pod"] = [hCopy substringWithRange:NSMakeRange(1, dash.location - 1)];\n'
        '      }\n'
        '      NSData* jd = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];\n'
        '      if (!jd.length) return;\n'
        '      int es = 0; std::vector<uint8_t> er;\n'
        '      bool ok = local_http("POST", "/v1/fairplay/auto_enroll", "application/json", jd.bytes, jd.length, &es, er);\n'
        '      logf("FP auto_enroll trigger dsid=%llu ok=%d http=%d", (unsigned long long)dsid, ok ? 1 : 0, es);\n'
        '      if (!ok || es >= 500) g_fp_auto_enroll_last_dsid.store(0, std::memory_order_release);\n'
        '    }\n'
        '  });\n'
        '}\n'
        'static void (*orig_prep_purchase_main)(id, SEL) = nullptr;\n'
        'static void hook_prep_purchase_main(id self, SEL _cmd) {\n'
        '  logf("PreparePurchaseTask main START");\n'
        '  if (orig_prep_purchase_main) orig_prep_purchase_main(self, _cmd);\n'
        '  logf("PreparePurchaseTask main END");\n'
        '}\n'
        'static void (*orig_purchase_req_main)(id, SEL) = nullptr;\n'
        'static void hook_purchase_req_main(id self, SEL _cmd) {\n'
        '  logf("PurchaseRequestTask main START");\n'
        '  if (orig_purchase_req_main) orig_purchase_req_main(self, _cmd);\n'
        '  logf("PurchaseRequestTask main END");\n'
        '}\n'
        'static void (*orig_ppt_main)(id, SEL) = nullptr;\n'
        'static void hook_ppt_main(id self, SEL _cmd) {\n'
        '  logf("PerformPurchaseTask main START");\n'
        '  if (orig_ppt_main) orig_ppt_main(self, _cmd);\n'
        '  logf("PerformPurchaseTask main END");\n'
        '}\n'
        'static void (*orig_ppt_auth2)(id, SEL, id, id) = nullptr;\n'
        'static void hook_ppt_auth2(id self, SEL _cmd, id req, id comp) {\n'
        '  logf("PerformPurchaseTask handleAuth2 START req=%d", req != nil ? 1 : 0);\n'
        '  if (comp) {\n'
        '    void (^origC)(id, id) = [(void (^)(id, id))comp copy];\n'
        '    void (^w)(id, id) = ^(id r, id e) {\n'
        '      g_last_auth_done_ms.store(monotonic_ms(), std::memory_order_release);\n'
        '      logf("PerformPurchaseTask handleAuth2 DONE res=%d err=%s", r != nil ? 1 : 0, describe_error_brief(e).UTF8String ?: "nil:0");\n'
        '      origC(r, e);\n'
        '    };\n'
        '    if (orig_ppt_auth2) orig_ppt_auth2(self, _cmd, req, w);\n'
        '    return;\n'
        '  }\n'
        '  if (orig_ppt_auth2) orig_ppt_auth2(self, _cmd, req, comp);\n'
        '}\n'
        'static void (*orig_ppt_auth_rh)(id, SEL, id, id) = nullptr;\n'
        'static void hook_ppt_auth_rh(id self, SEL _cmd, id req, id comp) {\n'
        '  logf("PerformPurchaseTask handleAuthRH START req=%d", req != nil ? 1 : 0);\n'
        '  if (comp) {\n'
        '    void (^origC)(id, id) = [(void (^)(id, id))comp copy];\n'
        '    void (^w)(id, id) = ^(id r, id e) {\n'
        '      g_last_auth_done_ms.store(monotonic_ms(), std::memory_order_release);\n'
        '      logf("PerformPurchaseTask handleAuthRH DONE res=%d err=%s", r != nil ? 1 : 0, describe_error_brief(e).UTF8String ?: "nil:0");\n'
        '      origC(r, e);\n'
        '    };\n'
        '    if (orig_ppt_auth_rh) orig_ppt_auth_rh(self, _cmd, req, w);\n'
        '    return;\n'
        '  }\n'
        '  if (orig_ppt_auth_rh) orig_ppt_auth_rh(self, _cmd, req, comp);\n'
        '}\n'
        'static void (*orig_ppt_dlg2)(id, SEL, id, id) = nullptr;\n'
        'static void hook_ppt_dlg2(id self, SEL _cmd, id req, id comp) {\n'
        '  logf("PerformPurchaseTask handleDlg2 START %s", describe_dialog_request(req).UTF8String ?: "nil");\n'
        '  if (orig_ppt_dlg2) orig_ppt_dlg2(self, _cmd, req, comp);\n'
        '}\n'
        'static void (*orig_ppt_dlg_rh)(id, SEL, id, id) = nullptr;\n'
        'static void hook_ppt_dlg_rh(id self, SEL _cmd, id req, id comp) {\n'
        '  logf("PerformPurchaseTask handleDlgRH START %s", describe_dialog_request(req).UTF8String ?: "nil");\n'
        '  if (orig_ppt_dlg_rh) orig_ppt_dlg_rh(self, _cmd, req, comp);\n'
        '}\n'
        'static void (*orig_ak_auth_ctx)(id, SEL, id, id) = nullptr;\n'
        'static void hook_ak_auth_ctx(id self, SEL _cmd, id ctx, id comp) {\n'
        '  NSString* svc = (ctx && [ctx respondsToSelector:sel_registerName("serviceType")])\n'
        '      ? [NSString stringWithFormat:@"%ld", (long)((NSInteger (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("serviceType"))] : @"?";\n'
        '  logf("AKAuthController authenticateWithContext START proc=%s svc=%s", g_proc, svc.UTF8String ?: "?");\n'
        '  if (comp) {\n'
        '    void (^origC)(id, id) = [(void (^)(id, id))comp copy];\n'
        '    void (^w)(id, id) = ^(id r, id e) {\n'
        '      NSString* ed = [e isKindOfClass:[NSError class]] ? describe_error_brief(e) : @"nil:0";\n'
        '      logf("AKAuthController authenticateWithContext DONE proc=%s hasRes=%d err=%s", g_proc, r != nil ? 1 : 0, ed.UTF8String ?: "nil:0");\n'
        '      origC(r, e);\n'
        '    };\n'
        '    if (orig_ak_auth_ctx) orig_ak_auth_ctx(self, _cmd, ctx, w);\n'
        '    return;\n'
        '  }\n'
        '  if (orig_ak_auth_ctx) orig_ak_auth_ctx(self, _cmd, ctx, comp);\n'
        '}\n'
    )
    ct = rep1(ct, 'static id (*orig_ams_auth_perform)(id, SEL) = nullptr;\n',
              extra_helpers + 'static id (*orig_ams_auth_perform)(id, SEL) = nullptr;\n',
              "auth_compat extra_helpers")

    # Forward-declare maybe_trigger_fp_auto_enroll before hook_purchase_proto_handle (~line 3408)
    ct = rep1(
        ct,
        'static void dd_fairplay_prefetch(NSDictionary* buyReply);\n',
        'static void dd_fairplay_prefetch(NSDictionary* buyReply);\n'
        'static void maybe_trigger_fp_auto_enroll(uint64_t dsid, NSString* xtok, NSString* sf, NSString* host);\n',
        "auth_compat fwd maybe_trigger_fp_auto_enroll",
    )

    # Wire auto_enroll right inside hook_purchase_proto_handle when dd_is_buy_path fires
    ct = rep1(
        ct,
        '    if (g_is_appstored && dd_is_buy_path(path)) dd_fairplay_prefetch(decodedObj);\n',
        '    if (g_is_appstored && dd_is_buy_path(path)) {\n'
        '      uint64_t edsid = 0; NSString* ebhost = nil; NSString* esf = nil; NSString* extok = nil;\n'
        '      dd_extract_buy_context_from_task(task, nullptr, nullptr, &edsid, &ebhost, &esf, &extok, nullptr, nullptr);\n'
        '      maybe_trigger_fp_auto_enroll(edsid, extok, esf, ebhost);\n'
        '      dd_fairplay_prefetch(decodedObj);\n'
        '    }\n',
        "auth_compat trigger fp auto_enroll",
    )

    # Install APSCourier hooks + extra appstored purchase hooks + AKAuthController
    old_ppt_hook = '        added += hook_method("PerformPurchaseTask", "handleAuthenticateRequest:purchase:purchaseQueue:completion:", false, (IMP)hook_ppt_auth, (IMP*)&orig_ppt_auth);\n'
    new_ppt_hooks = (
        old_ppt_hook
        + '        added += hook_method("PerformPurchaseTask", "main", false, (IMP)hook_ppt_main, (IMP*)&orig_ppt_main);\n'
        + '        added += hook_method("PreparePurchaseTask", "main", false, (IMP)hook_prep_purchase_main, (IMP*)&orig_prep_purchase_main);\n'
        + '        added += hook_method("PurchaseRequestTask", "main", false, (IMP)hook_purchase_req_main, (IMP*)&orig_purchase_req_main);\n'
        + '        added += hook_method("PerformPurchaseTask", "handleAuthenticateRequest:completion:", false, (IMP)hook_ppt_auth2, (IMP*)&orig_ppt_auth2);\n'
        + '        added += hook_method("PerformPurchaseTask", "handleAuthenticateRequest:resultHandler:", false, (IMP)hook_ppt_auth_rh, (IMP*)&orig_ppt_auth_rh);\n'
        + '        added += hook_method("PerformPurchaseTask", "handleDialogRequest:completion:", false, (IMP)hook_ppt_dlg2, (IMP*)&orig_ppt_dlg2);\n'
        + '        added += hook_method("PerformPurchaseTask", "handleDialogRequest:resultHandler:", false, (IMP)hook_ppt_dlg_rh, (IMP*)&orig_ppt_dlg_rh);\n'
    )
    ct = rep1(ct, old_ppt_hook, new_ppt_hooks, "auth_compat extra ppt hooks")
    ct = ct.replace(
        '      added += hook_method("AMSAuthenticateTask", "performAuthentication", false, (IMP)hook_ams_auth_perform, (IMP*)&orig_ams_auth_perform);\n',
        '      added += hook_method("AMSAuthenticateTask", "performAuthentication", false, (IMP)hook_ams_auth_perform, (IMP*)&orig_ams_auth_perform);\n'
        '      added += hook_method("AKAppleIDAuthenticationController", "authenticateWithContext:completion:", false, (IMP)hook_ak_auth_ctx, (IMP*)&orig_ak_auth_ctx);\n',
    )
    ct = rep1(
        ct,
        '    if (g_is_akd) {\n',
        '    if (g_is_apsd && objc_getClass("APSCourier") != Nil) {\n'
        '      added += hook_method("APSCourier", "_copyClientIdentityFromKeychain:", false, (IMP)hook_aps_copy_id, (IMP*)&orig_aps_copy_id);\n'
        '      added += hook_method("APSCourier", "_getClientIdentity", false, (IMP)hook_aps_get_id, (IMP*)&orig_aps_get_id);\n'
        '      added += hook_method("APSCourier", "hasIdentity", false, (IMP)hook_aps_has_id, (IMP*)&orig_aps_has_id);\n'
        '      added += hook_method("APSCourier", "connectionDelegateHasIdentity:", false, (IMP)hook_aps_del_has_id, (IMP*)&orig_aps_del_has_id);\n'
        '      added += hook_method("APSCourier", "_deleteClientIdentityRequestingReplacement", false, (IMP)hook_aps_del_id, (IMP*)&orig_aps_del_id);\n'
        '      added += hook_method("APSCourier", "_processInvalidIdentity", false, (IMP)hook_aps_inv_id, (IMP*)&orig_aps_inv_id);\n'
        '    }\n'
        '    if (g_is_akd) {\n',
        "auth_compat install APSCourier hooks",
    )
    ct = rep1(
        ct,
        '      "AuthKitUIService", "AuthenticationServicesUI", "AuthorizationPromptService",',
        '      "AuthKitUIService", "AuthenticationServicesUI", "AuthorizationPromptService", "StoreKitUIService",',
        "auth_compat StoreKitUIService proc",
    )
    ct = rep1(
        ct,
        '  g_is_akd = (strcmp(g_proc, "akd") == 0);\n',
        '  g_is_akd = (strcmp(g_proc, "akd") == 0);\n  g_is_apsd = (strcmp(g_proc, "apsd") == 0);\n',
        "auth_compat g_is_apsd init",
    )
    ct = rep1(
        ct,
        '                      strcmp(g_proc, "AuthorizationPromptService") == 0;',
        '                      strcmp(g_proc, "AuthorizationPromptService") == 0 ||\n                      strcmp(g_proc, "StoreKitUIService") == 0;',
        "auth_compat StoreKitUIService baa",
    )

    # r64: iOS 16.5 AMSURLSession hooks (tiann/iauth only hooked iOS 26/27 5-arg createDataTaskWithRequest:...,
    # so rewrite_store_request(), StoreReq/StoreResp, rewrite_buy_as_redownload(), and schedule_configurator_bootstrap()
    # never fired on iOS 16.5!). Use ABI-exact _prepareRequest:properties:error: + _completeTask:decodedObject:error:
    # + dataTaskWithRequest:[signpostID:]completionHandler: (zero block-arg-count guesswork!).
    # r65: CRITICAL FIX — auth.itunes.apple.com/auth/v1/native/fast/ (with trailing slash) returns
    # HTTP 204 / 301 / 404 HTML, whereas /auth/v1/native/fast (NO trailing slash, matching nx789j)
    # returns HTTP 200 text/xml from MZAuth!
    if '    comps.path = @"/auth/v1/native/fast/";\n' in ct:
        ct = rep1(
            ct,
            '    comps.path = @"/auth/v1/native/fast/";\n',
            '    comps.path = @"/auth/v1/native/fast";\n',
            "auth_compat strip trailing slash on /auth/v1/native/fast",
        )
    else:
        assert '    comps.path = @"/auth/v1/native/fast";\n' in ct, (
            "missing /auth/v1/native/fast path assignment"
        )

    # Also gate dt:1 helpers on read_auth_native_mode() == kMacFast so live A/B switching via auth_native_mode.txt works.
    ct = rep1(
        ct,
        'static id hook_fp_devtype_dt1(id, SEL) { return @"dt:1"; }\n',
        'static id (*orig_fp_devtype_dt1)(id, SEL) = nullptr;\n'
        'static id hook_fp_devtype_dt1(id self, SEL _cmd) {\n'
        '  if (read_auth_native_mode() == AuthNativeMode::kMacFast) return @"dt:1";\n'
        '  return orig_fp_devtype_dt1 ? orig_fp_devtype_dt1(self, _cmd) : nil;\n'
        '}\n',
        "auth_compat dt1 mode gate AMSUserAgent",
    )
    ct = rep1(
        ct,
        'static id hook_ss_fp_devtype(id, SEL) { return @"dt:1"; }\n',
        'static id (*orig_ss_fp_devtype)(id, SEL) = nullptr;\n'
        'static id hook_ss_fp_devtype(id self, SEL _cmd) {\n'
        '  if (read_auth_native_mode() == AuthNativeMode::kMacFast) return @"dt:1";\n'
        '  return orig_ss_fp_devtype ? orig_ss_fp_devtype(self, _cmd) : nil;\n'
        '}\n',
        "auth_compat dt1 mode gate SSDevice",
    )
    ct = ct.replace(
        'hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false, (IMP)hook_fp_devtype_dt1, nullptr);',
        'hook_method("AMSUserAgent", "_sharedComponentFairPlayDeviceType", false, (IMP)hook_fp_devtype_dt1, (IMP*)&orig_fp_devtype_dt1);',
    )
    ct = rep1(
        ct,
        'hook_method("SSDevice", "_fairPlayDeviceTypeString", false, (IMP)hook_ss_fp_devtype, nullptr);',
        'hook_method("SSDevice", "_fairPlayDeviceTypeString", false, (IMP)hook_ss_fp_devtype, (IMP*)&orig_ss_fp_devtype);',
        "auth_compat SSDevice orig",
    )

    ios16_ams_hooks = r'''
static char kCfgAuthAssocKey = 0;
static char kStoreTraceLoggedKey = 0;

static void ams16_copy_assoc(id src, id dst) {
  if (!src || !dst || src == dst) return;
  id logged = objc_getAssociatedObject(src, &kStoreTraceLoggedKey);
  if (logged) objc_setAssociatedObject(dst, &kStoreTraceLoggedKey, logged, OBJC_ASSOCIATION_RETAIN);
  id cfg = objc_getAssociatedObject(src, &kCfgAuthAssocKey);
  if (cfg) objc_setAssociatedObject(dst, &kCfgAuthAssocKey, cfg, OBJC_ASSOCIATION_COPY);
}

static id ams16_prepare_and_trace(id req, NSData* __autoreleasing* outCfgAuth, bool alreadyLogged = false) {
  NSData* cfgAuthBody = extract_configurator_auth_payload(req);
  if (outCfgAuth) *outCfgAuth = cfgAuthBody;
  bool wasLogged = alreadyLogged || (req && objc_getAssociatedObject(req, &kStoreTraceLoggedKey) != nil);
  id effReq = rewrite_store_request(req);
  if (effReq != req) ams16_copy_assoc(req, effReq);
  if (g_is_appstored) dd_capture_request(effReq);
  if ([effReq isKindOfClass:[NSURLRequest class]]) {
    NSURLRequest* ur = (NSURLRequest*)effReq;
    NSURL* u = ur.URL;
    NSString* host = u.host.lowercaseString ?: @"";
    NSString* path = u.path ?: @"/";
    bool want_trace = host_wants_store_trace(host) &&
                      ![host hasPrefix:@"bag."] &&
                      ![host hasPrefix:@"init."] &&
                      ![path containsString:@"/bag."];
    if (want_trace && !wasLogged && !objc_getAssociatedObject(effReq, &kStoreTraceLoggedKey)) {
      NSString* ct = [ur valueForHTTPHeaderField:@"Content-Type"] ?: @"none";
      NSString* ua = [ur valueForHTTPHeaderField:@"User-Agent"] ?: @"none";
      NSString* sigHdr = [ur valueForHTTPHeaderField:@"X-Apple-ActionSignature"];
      NSString* ckNames = cookie_names_only([ur valueForHTTPHeaderField:@"Cookie"]);
      NSString* hkeys = join_key_names(ur.allHTTPHeaderFields);
      NSString* bkeys = @"none";
      NSString* bguid = @"none";
      NSString* bpp = @"none";
      const char* bkb = "none";
      NSData* bd = ur.HTTPBody;
      if (bd.length > 0 && bd.length < 262144) {
        id parsed = [NSJSONSerialization JSONObjectWithData:bd options:0 error:nil];
        if (![parsed isKindOfClass:[NSDictionary class]]) {
          parsed = [NSPropertyListSerialization propertyListWithData:bd options:0 format:NULL error:nil];
        }
        if ([parsed isKindOfClass:[NSDictionary class]]) {
          NSDictionary* pd = (NSDictionary*)parsed;
          bkeys = join_key_names(pd);
          if ([pd[@"guid"] isKindOfClass:[NSString class]]) bguid = pd[@"guid"];
          if ([pd[@"pricingParameters"] isKindOfClass:[NSString class]]) bpp = pd[@"pricingParameters"];
          if ([pd[@"kbsync"] isKindOfClass:[NSData class]]) bkb = "data";
          else if ([pd[@"kbsync"] isKindOfClass:[NSString class]]) bkb = "str";
        }
      }
      logf("StoreReq16 %s %s%s ct=%s sig=%lu guid=%s pp=%s kb=%s ck=[%s] ua=%.80s hkeys=[%s] body=%lu bkeys=[%s]",
           ur.HTTPMethod.UTF8String ?: "?", host.UTF8String ?: "?", path.UTF8String ?: "/",
           ct.UTF8String ?: "none", static_cast<unsigned long>(sigHdr.length),
           bguid.UTF8String ?: "none", bpp.UTF8String ?: "none", bkb,
           ckNames.UTF8String ?: "none",
           ua.UTF8String ?: "none", hkeys.UTF8String ?: "none",
           static_cast<unsigned long>(bd.length), bkeys.UTF8String ?: "none");
      objc_setAssociatedObject(effReq, &kStoreTraceLoggedKey, @YES, OBJC_ASSOCIATION_RETAIN);
    } else if (wasLogged) {
      objc_setAssociatedObject(effReq, &kStoreTraceLoggedKey, @YES, OBJC_ASSOCIATION_RETAIN);
    }
  }
  return effReq;
}

static id (*orig_ams16_prep)(id, SEL, id, id, NSError**) = nullptr;
static id hook_ams16_prep(id self, SEL _cmd, id req, id props, NSError** errOut) {
  if (g_is_appstored) g_appstored_stage.store("ams16_prep", std::memory_order_release);
  NSData* cfgAuth = nil;
  id effReq = ams16_prepare_and_trace(req, &cfgAuth);
  bool wasLogged = (effReq && objc_getAssociatedObject(effReq, &kStoreTraceLoggedKey) != nil);
  id out = orig_ams16_prep ? orig_ams16_prep(self, _cmd, effReq, props, errOut) : effReq;
  if (out && [out isKindOfClass:[NSURLRequest class]]) {
    id eff2 = ams16_prepare_and_trace(out, cfgAuth ? nullptr : &cfgAuth, wasLogged);
    if (eff2) out = eff2;
    if (cfgAuth.length > 0) {
      objc_setAssociatedObject(out, &kCfgAuthAssocKey, cfgAuth, OBJC_ASSOCIATION_COPY);
    }
  }
  return out;
}

static id (*orig_ams16_dt_sig)(id, SEL, id, unsigned long long, id) = nullptr;
static id hook_ams16_dt_sig(id self, SEL _cmd, id req, unsigned long long sp, id comp) {
  if (g_is_appstored) g_appstored_stage.store("ams16_dt_sig", std::memory_order_release);
  NSData* cfgAuth = nil;
  id effReq = ams16_prepare_and_trace(req, &cfgAuth);
  id task = orig_ams16_dt_sig ? orig_ams16_dt_sig(self, _cmd, effReq, sp, comp) : nil;
  if (task && cfgAuth.length > 0) {
    objc_setAssociatedObject(task, &kCfgAuthAssocKey, cfgAuth, OBJC_ASSOCIATION_COPY);
  }
  return task;
}

static id (*orig_ams16_dt)(id, SEL, id, id) = nullptr;
static id hook_ams16_dt(id self, SEL _cmd, id req, id comp) {
  if (g_is_appstored) g_appstored_stage.store("ams16_dt", std::memory_order_release);
  NSData* cfgAuth = nil;
  id effReq = ams16_prepare_and_trace(req, &cfgAuth);
  id task = orig_ams16_dt ? orig_ams16_dt(self, _cmd, effReq, comp) : nil;
  if (task && cfgAuth.length > 0) {
    objc_setAssociatedObject(task, &kCfgAuthAssocKey, cfgAuth, OBJC_ASSOCIATION_COPY);
  }
  return task;
}

static void (*orig_ams16_complete)(id, SEL, id, id, id) = nullptr;
static void hook_ams16_complete(id self, SEL _cmd, id task, id decodedObj, id error) {
  if (g_is_appstored) g_appstored_stage.store("ams16_complete", std::memory_order_release);
  NSURLRequest* req = (task && [task respondsToSelector:sel_registerName("currentRequest")])
      ? ((NSURLRequest* (*)(id, SEL))objc_msgSend)(task, sel_registerName("currentRequest")) : nil;
  if (!req && task && [task respondsToSelector:sel_registerName("originalRequest")]) {
    req = ((NSURLRequest* (*)(id, SEL))objc_msgSend)(task, sel_registerName("originalRequest"));
  }
  NSURL* u = [req isKindOfClass:[NSURLRequest class]] ? req.URL : nil;
  NSString* host = u.host.lowercaseString ?: @"";
  NSString* path = u.path ?: @"/";
  bool want_trace = host_wants_store_trace(host) &&
                    ![host hasPrefix:@"bag."] &&
                    ![host hasPrefix:@"init."] &&
                    ![path containsString:@"/bag."];
  NSData* cfgAuth = task ? (NSData*)objc_getAssociatedObject(task, &kCfgAuthAssocKey) : nil;
  if (!cfgAuth && req) cfgAuth = (NSData*)objc_getAssociatedObject(req, &kCfgAuthAssocKey);

  if (want_trace) {
    long httpSt = 0;
    NSString* actHdr = nil;
    NSString* retryAfter = nil;
    NSString* locHdr = nil;
    NSString* rct = nil;
    NSString* setCk = @"none";
    id resp = (task && [task respondsToSelector:sel_registerName("response")])
        ? ((id (*)(id, SEL))objc_msgSend)(task, sel_registerName("response")) : nil;
    if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
      NSHTTPURLResponse* hr = (NSHTTPURLResponse*)resp;
      httpSt = static_cast<long>(hr.statusCode);
      actHdr = [hr valueForHTTPHeaderField:@"X-Apple-Action"];
      retryAfter = [hr valueForHTTPHeaderField:@"Retry-After"];
      locHdr = [hr valueForHTTPHeaderField:@"Location"];
      rct = [hr valueForHTTPHeaderField:@"Content-Type"];
      setCk = set_cookie_names_only(hr);
    }
    long failType = 0, statusNum = -9999, errNum = 0;
    int hasAcct = 0, hasTok = 0, clrTok = -1, hasDlg = 0, items = 0;
    NSString* pkeys = @"none";
    NSString* custMsg = nil;
    NSString* errKey = nil;
    if ([decodedObj isKindOfClass:[NSDictionary class]]) {
      NSDictionary* pd = (NSDictionary*)decodedObj;
      pkeys = join_key_names(pd);
      id ft = pd[@"failureType"];
      if ([ft respondsToSelector:@selector(integerValue)]) failType = [ft integerValue];
      id st = pd[@"status"];
      if ([st respondsToSelector:@selector(integerValue)]) statusNum = [st integerValue];
      id en = pd[@"errorNumber"];
      if ([en respondsToSelector:@selector(integerValue)]) errNum = [en integerValue];
      if ([pd[@"errorMessageKey"] isKindOfClass:[NSString class]]) errKey = pd[@"errorMessageKey"];
      hasAcct = (pd[@"accountInfo"] != nil || pd[@"dsPersonId"] != nil) ? 1 : 0;
      hasTok = (pd[@"passwordToken"] != nil) ? 1 : 0;
      if (pd[@"clearToken"] != nil) {
        clrTok = [pd[@"clearToken"] respondsToSelector:@selector(boolValue)] ? ([pd[@"clearToken"] boolValue] ? 1 : 0) : 2;
      }
      hasDlg = [pd[@"dialog"] isKindOfClass:[NSDictionary class]] ? 1 : 0;
      if ([pd[@"customerMessage"] isKindOfClass:[NSString class]]) custMsg = pd[@"customerMessage"];
      NSArray* list = [pd[@"songList"] isKindOfClass:[NSArray class]] ? pd[@"songList"]
                    : ([pd[@"items"] isKindOfClass:[NSArray class]] ? pd[@"items"] : nil);
      if (list) items = static_cast<int>(list.count);
      if (cfgAuth.length > 0 && httpSt == 200 && hasTok && !error) {
        id dsObj = pd[@"dsPersonId"];
        NSString* dsidStr = [dsObj isKindOfClass:[NSString class]] ? (NSString*)dsObj
                          : ([dsObj isKindOfClass:[NSNumber class]] ? [(NSNumber*)dsObj stringValue] : nil);
        schedule_configurator_bootstrap(cfgAuth, dsidStr);
      }
    }
    if (cfgAuth.length > 0 && store_auth_was_throttled(error)) {
      logf("StoreAuth16 throttled: starting Configurator session");
      schedule_configurator_bootstrap(cfgAuth, nil);
    }
    NSString* errBrief = [error isKindOfClass:[NSError class]] ? describe_error_brief(error) : @"nil:0";
    logf("StoreResp16 host=%s path=%s http=%ld loc=%s ct=%s setck=[%s] keys=[%s] fail=%ld st=%ld errNo=%ld errKey=%s acct=%d tok=%d clr=%d items=%d dlg=%d act=%s ra=%s msg=%s err=%s",
         host.UTF8String ?: "?", path.UTF8String ?: "/", httpSt,
         locHdr ? locHdr.UTF8String : "none",
         rct ? rct.UTF8String : "none", setCk.UTF8String ?: "none", pkeys.UTF8String ?: "none",
         failType, statusNum, errNum, errKey ? errKey.UTF8String : "none",
         hasAcct, hasTok, clrTok, items, hasDlg,
         actHdr ? actHdr.UTF8String : "none", retryAfter ? retryAfter.UTF8String : "none",
         custMsg ? custMsg.UTF8String : "none", errBrief.UTF8String ?: "nil:0");
    if (g_is_appstored && dd_is_buy_path(path)) {
      uint64_t edsid = 0; NSString* ebhost = nil; NSString* esf = nil; NSString* extok = nil;
      dd_extract_buy_context_from_task(task, nullptr, nullptr, &edsid, &ebhost, &esf, &extok, nullptr, nullptr);
      maybe_trigger_fp_auto_enroll(edsid, extok, esf, ebhost);
      if ([decodedObj isKindOfClass:[NSDictionary class]]) dd_fairplay_prefetch((NSDictionary*)decodedObj);
    }
  }
  if (orig_ams16_complete) orig_ams16_complete(self, _cmd, task, decodedObj, error);
}
'''
    ct = rep1(
        ct,
        'static void (*orig_sess_create)(id, SEL, id, unsigned long long, id, id, id) = nullptr;\n',
        ios16_ams_hooks + '\nstatic void (*orig_sess_create)(id, SEL, id, unsigned long long, id, id, id) = nullptr;\n',
        "auth_compat ios16 AMSURLSession hooks",
    )
    ct = ct.replace(
        'added += hook_method("AMSURLSession", "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:", false, (IMP)hook_sess_create, (IMP*)&orig_sess_create);',
        'added += hook_method("AMSURLSession", "createDataTaskWithRequest:signpostID:activity:dataTaskCreationCompletionHandler:requestCompletionHandler:", false, (IMP)hook_sess_create, (IMP*)&orig_sess_create);\n'
        '      added += hook_method("AMSURLSession", "_prepareRequest:properties:error:", false, (IMP)hook_ams16_prep, (IMP*)&orig_ams16_prep);\n'
        '      added += hook_method("AMSURLSession", "dataTaskWithRequest:signpostID:completionHandler:", false, (IMP)hook_ams16_dt_sig, (IMP*)&orig_ams16_dt_sig);\n'
        '      added += hook_method("AMSURLSession", "dataTaskWithRequest:completionHandler:", false, (IMP)hook_ams16_dt, (IMP*)&orig_ams16_dt);\n'
        '      added += hook_method("AMSURLSession", "_completeTask:decodedObject:error:", false, (IMP)hook_ams16_complete, (IMP*)&orig_ams16_complete);',
    )
    # r66: appstored crash breadcrumb logger + async-signal-safe fault reporter
    appstored_crash_code = r'''
static std::atomic<const char*> g_appstored_stage{"init"};
static char g_crash_log_path[256] = "";
static uintptr_t g_crash_self_base = 0;
static uintptr_t g_crash_exe_base = 0;
static NSUncaughtExceptionHandler* g_prev_exc_handler = nullptr;
static struct sigaction g_prev_sa_segv{}, g_prev_sa_bus{}, g_prev_sa_abrt{}, g_prev_sa_ill{}, g_prev_sa_trap{};

static size_t crash_u64_hex(char* buf, uint64_t v) {
  static const char kHex[] = "0123456789abcdef";
  char tmp[16];
  int n = 0;
  if (v == 0) { buf[0] = '0'; return 1; }
  while (v > 0 && n < 16) { tmp[n++] = kHex[v & 0xfu]; v >>= 4; }
  for (int i = 0; i < n; ++i) buf[i] = tmp[n - 1 - i];
  return static_cast<size_t>(n);
}

static size_t crash_i32_dec(char* buf, int32_t v) {
  if (v == 0) { buf[0] = '0'; return 1; }
  size_t pos = 0;
  uint32_t u = 0;
  if (v < 0) { buf[pos++] = '-'; u = static_cast<uint32_t>(-static_cast<int64_t>(v)); }
  else { u = static_cast<uint32_t>(v); }
  char tmp[12];
  int n = 0;
  while (u > 0 && n < 12) { tmp[n++] = static_cast<char>('0' + (u % 10u)); u /= 10u; }
  for (int i = 0; i < n; ++i) buf[pos++] = tmp[n - 1 - i];
  return pos;
}

static void crash_append(char* buf, size_t* off, size_t cap, const char* s) {
  if (!s) return;
  while (*s && *off + 1 < cap) buf[(*off)++] = *s++;
}

static void appstored_signal_handler(int sig, siginfo_t* si, void* uctx) {
  if (g_crash_log_path[0]) {
    int fd = open(g_crash_log_path, O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd >= 0) {
      char buf[512];
      size_t off = 0;
      const char* stage = g_appstored_stage.load(std::memory_order_acquire);
      crash_append(buf, &off, sizeof(buf), "[CRASH] [appstored:");
      off += crash_i32_dec(buf + off, static_cast<int32_t>(getpid()));
      crash_append(buf, &off, sizeof(buf), "] sig=");
      off += crash_i32_dec(buf + off, sig);
      crash_append(buf, &off, sizeof(buf), " code=");
      off += crash_i32_dec(buf + off, si ? si->si_code : 0);
      crash_append(buf, &off, sizeof(buf), " addr=0x");
      off += crash_u64_hex(buf + off, si ? reinterpret_cast<uintptr_t>(si->si_addr) : 0ULL);
#if defined(__aarch64__) && defined(__APPLE__)
      uint64_t pc = 0, lr = 0;
      if (uctx) {
        ucontext_t* uc = static_cast<ucontext_t*>(uctx);
        if (uc->uc_mcontext) {
          pc = static_cast<uint64_t>(uc->uc_mcontext->__ss.__pc);
          lr = static_cast<uint64_t>(uc->uc_mcontext->__ss.__lr);
        }
      }
      crash_append(buf, &off, sizeof(buf), " pc=0x");
      off += crash_u64_hex(buf + off, pc);
      crash_append(buf, &off, sizeof(buf), " lr=0x");
      off += crash_u64_hex(buf + off, lr);
#else
      (void)uctx;
#endif
      crash_append(buf, &off, sizeof(buf), " exe=0x");
      off += crash_u64_hex(buf + off, static_cast<uint64_t>(g_crash_exe_base));
      crash_append(buf, &off, sizeof(buf), " self=0x");
      off += crash_u64_hex(buf + off, static_cast<uint64_t>(g_crash_self_base));
      crash_append(buf, &off, sizeof(buf), " stage=");
      crash_append(buf, &off, sizeof(buf), stage ? stage : "?");
      crash_append(buf, &off, sizeof(buf), "\n");
      (void)write(fd, buf, off);
      close(fd);
    }
  }
  const struct sigaction* prev = nullptr;
  if (sig == SIGSEGV) prev = &g_prev_sa_segv;
  else if (sig == SIGBUS) prev = &g_prev_sa_bus;
  else if (sig == SIGABRT) prev = &g_prev_sa_abrt;
  else if (sig == SIGILL) prev = &g_prev_sa_ill;
  else if (sig == SIGTRAP) prev = &g_prev_sa_trap;
  if (prev && (prev->sa_flags & SA_SIGINFO) && prev->sa_sigaction) {
    prev->sa_sigaction(sig, si, uctx);
  } else if (prev && prev->sa_handler && prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN) {
    prev->sa_handler(sig);
  } else {
    signal(sig, SIG_DFL);
    raise(sig);
  }
}

static void appstored_uncaught_exception(NSException* exc) {
  const char* stage = g_appstored_stage.load(std::memory_order_acquire);
  logf("[CRASH] NSException name=%s reason=%s stage=%s",
       exc.name.UTF8String ?: "?", exc.reason.UTF8String ?: "?", stage ? stage : "?");
  NSArray<NSString*>* syms = exc.callStackSymbols;
  for (NSUInteger i = 0; i < syms.count && i < 24; ++i) {
    logf("[CRASH_CS %2lu] %s", static_cast<unsigned long>(i), syms[i].UTF8String ?: "?");
  }
  if (g_prev_exc_handler) g_prev_exc_handler(exc);
}

static const char* (*orig_fm_fsrep)(id, SEL, NSString*) = nullptr;
static const char* hook_fm_fsrep(id self, SEL _cmd, NSString* path) {
  if (!path || ![path isKindOfClass:[NSString class]] || path.length == 0) {
    const char* stage = g_appstored_stage.load(std::memory_order_acquire);
    logf("[FSREP_NIL] path=%s len=%lu stage=%s",
         path ? "empty" : "nil",
         [path isKindOfClass:[NSString class]] ? static_cast<unsigned long>(path.length) : 0UL,
         stage ? stage : "?");
    NSArray<NSString*>* syms = [NSThread callStackSymbols];
    for (NSUInteger i = 0; i < syms.count && i < 20; ++i) {
      logf("[FSREP_CS %2lu] %s", static_cast<unsigned long>(i), syms[i].UTF8String ?: "?");
    }
  }
  return orig_fm_fsrep ? orig_fm_fsrep(self, _cmd, path) : nullptr;
}

static void install_appstored_crash_logger() {
  strlcpy(g_crash_log_path, log_path(), sizeof(g_crash_log_path));
  Dl_info dli{};
  if (dladdr(reinterpret_cast<const void*>(&appstored_signal_handler), &dli)) {
    g_crash_self_base = reinterpret_cast<uintptr_t>(dli.dli_fbase);
  }
  g_crash_exe_base = reinterpret_cast<uintptr_t>(_dyld_get_image_header(0));
  g_prev_exc_handler = NSGetUncaughtExceptionHandler();
  NSSetUncaughtExceptionHandler(appstored_uncaught_exception);
  struct sigaction sa{};
  sa.sa_sigaction = appstored_signal_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
  sigaction(SIGSEGV, &sa, &g_prev_sa_segv);
  sigaction(SIGBUS, &sa, &g_prev_sa_bus);
  sigaction(SIGABRT, &sa, &g_prev_sa_abrt);
  sigaction(SIGILL, &sa, &g_prev_sa_ill);
  sigaction(SIGTRAP, &sa, &g_prev_sa_trap);
  logf("appstored crash tracer active (exe=0x%lx self=0x%lx)",
       static_cast<unsigned long>(g_crash_exe_base),
       static_cast<unsigned long>(g_crash_self_base));
}

static bool hook_method_checked(const char* cls_name, const char* sel_name, bool is_class_method,
                                IMP replacement, IMP* orig_out, const char* expected_prefix) {
  Class cls = objc_getClass(cls_name);
  if (!cls) return false;
  SEL sel = sel_registerName(sel_name);
  Method m = is_class_method ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
  if (!m) return false;
  const char* enc = method_getTypeEncoding(m) ?: "";
  if (method_getImplementation(m) == replacement) return false;
  if (expected_prefix && expected_prefix[0] && strcmp(enc, expected_prefix) != 0) {
    logf("HOOK_SKIP_ABI %s[%s %s] got=%s want=%s",
         is_class_method ? "+" : "-", cls_name, sel_name, enc, expected_prefix);
    return false;
  }
  bool ok = hook_method(cls_name, sel_name, is_class_method, replacement, orig_out);
  if (ok) {
    logf("HOOK_ABI %s[%s %s] enc=%s",
         is_class_method ? "+" : "-", cls_name, sel_name, enc);
  }
  return ok;
}
'''
    ct = rep1(
        ct,
        '#include <sys/time.h>\n',
        '#include <signal.h>\n#include <sys/time.h>\n#include <sys/ucontext.h>\n',
        "auth_compat signal/ucontext include",
    )
    ct = rep1(
        ct,
        'bool hook_method(const char* cls_name, const char* sel_name, bool is_class_method,\n'
        '                 IMP replacement, IMP* orig_out) {\n',
        appstored_crash_code + '\nbool hook_method(const char* cls_name, const char* sel_name, bool is_class_method,\n'
        '                 IMP replacement, IMP* orig_out) {\n',
        "auth_compat appstored crash logger",
    )
    # Wait: hook_method is called inside hook_method_checked above, so forward-declare hook_method!
    ct = ct.replace(
        appstored_crash_code + '\nbool hook_method(',
        'bool hook_method(const char* cls_name, const char* sel_name, bool is_class_method, IMP replacement, IMP* orig_out);\n'
        + appstored_crash_code + '\nbool hook_method(',
        1,
    )
    ct = rep1(
        ct,
        '  if (g_is_appstored && dd_is_store_buy_host(host) && dd_is_buy_path(path)) {\n'
        '    NSMutableURLRequest* mreq = [urlReq mutableCopy];\n'
        '    if (!mreq) return req;\n'
        '    [mreq setValue:kMacStoreBuyUA forHTTPHeaderField:@"User-Agent"];\n'
        '    [mreq setValue:nil forHTTPHeaderField:@"X-Apple-TA-Device"];\n'
        '    [mreq setValue:nil forHTTPHeaderField:@"X-Apple-TA-OS-Version"];\n'
        '    logf("rewrite POST %s User-Agent -> MacAppStore (dt:1)", path.UTF8String ?: "/");\n'
        '    rewrite_buy_as_redownload(mreq);\n'
        '    return mreq;\n'
        '  }\n',
        '  if (g_is_appstored && dd_is_store_buy_host(host) && dd_is_buy_path(path)) {\n'
        '    NSString* curUA = [urlReq valueForHTTPHeaderField:@"User-Agent"];\n'
        '    bool hasTA = ([urlReq valueForHTTPHeaderField:@"X-Apple-TA-Device"] != nil ||\n'
        '                  [urlReq valueForHTTPHeaderField:@"X-Apple-TA-OS-Version"] != nil);\n'
        '    bool needRdl = false;\n'
        '    pthread_mutex_lock(&g_redownload_mu);\n'
        '    needRdl = (g_redownload_since.count > 0);\n'
        '    pthread_mutex_unlock(&g_redownload_mu);\n'
        '    if ([curUA isEqualToString:kMacStoreBuyUA] && !hasTA && !needRdl) {\n'
        '      return req;\n'
        '    }\n'
        '    NSMutableURLRequest* mreq = [urlReq mutableCopy];\n'
        '    if (!mreq) return req;\n'
        '    if (![curUA isEqualToString:kMacStoreBuyUA] || hasTA) {\n'
        '      [mreq setValue:kMacStoreBuyUA forHTTPHeaderField:@"User-Agent"];\n'
        '      [mreq setValue:nil forHTTPHeaderField:@"X-Apple-TA-Device"];\n'
        '      [mreq setValue:nil forHTTPHeaderField:@"X-Apple-TA-OS-Version"];\n'
        '      logf("rewrite POST %s User-Agent -> MacAppStore (dt:1)", path.UTF8String ?: "/");\n'
        '    }\n'
        '    if (needRdl) rewrite_buy_as_redownload(mreq);\n'
        '    return mreq;\n'
        '  }\n',
        "auth_compat dedup buyProduct rewrite",
    )
    ct = rep1(
        ct,
        '              if (!isSignInReq && sessionMissing && store_password_just_entered() &&\n'
        '                  wait_for_configurator_session()) {\n',
        '              if (!isSignInReq && sessionMissing &&\n'
        '                  wait_for_configurator_session()) {\n',
        "auth_compat first-tap configurator wait",
    )
    ct = rep1(
        ct,
        'static void hook_import_purchase_main(id self, SEL _cmd) {\n'
        '  id items = get_ivar_obj(self, "_storeItems");\n'
        '  unsigned long cnt = [items isKindOfClass:[NSArray class]] ? static_cast<unsigned long>([(NSArray*)items count]) : 0UL;\n'
        '  logf("PurchaseImportTask main items=%lu", cnt);\n'
        '  if (orig_import_purchase_main) orig_import_purchase_main(self, _cmd);\n'
        '}\n',
        'static void hook_import_purchase_main(id self, SEL _cmd) {\n'
        '  g_appstored_stage.store("import_purchase_start", std::memory_order_release);\n'
        '  id items = get_ivar_obj(self, "_storeItems");\n'
        '  unsigned long cnt = [items isKindOfClass:[NSArray class]] ? static_cast<unsigned long>([(NSArray*)items count]) : 0UL;\n'
        '  logf("PurchaseImportTask main items=%lu", cnt);\n'
        '  if (orig_import_purchase_main) orig_import_purchase_main(self, _cmd);\n'
        '  g_appstored_stage.store("import_purchase_end", std::memory_order_release);\n'
        '  logf("PurchaseImportTask main END");\n'
        '}\n',
        "auth_compat PurchaseImportTask breadcrumbs",
    )
    ct = rep1(
        ct,
        'static void hook_asd_set_install_units(id self, SEL _cmd, long long units) {\n',
        'static void hook_asd_set_install_units(id self, SEL _cmd, long long units) {\n'
        '  g_appstored_stage.store("asd_set_install_units", std::memory_order_release);\n',
        "auth_compat asd_set_install_units stage",
    )
    ct = rep1(
        ct,
        'static void hook_asd_set_phase(id self, SEL _cmd, long long phase) {\n',
        'static void hook_asd_set_phase(id self, SEL _cmd, long long phase) {\n'
        '  g_appstored_stage.store("asd_set_phase", std::memory_order_release);\n',
        "auth_compat asd_set_phase stage",
    )
    ct = rep1(
        ct,
        'static void hook_asset_set_progress(id self, SEL _cmd, id block) {\n',
        'static void hook_asset_set_progress(id self, SEL _cmd, id block) {\n'
        '  g_appstored_stage.store("asset_set_progress", std::memory_order_release);\n',
        "auth_compat asset_set_progress stage",
    )
    ct = rep1(
        ct,
        'static void hook_app_dl_main(id self, SEL _cmd, id handler) {\n'
        '  if (!orig_app_dl_main) return;\n'
        '  NSOperationQueue* queue = NSOperationQueue.currentQueue;\n',
        'static void hook_app_dl_main(id self, SEL _cmd, id handler) {\n'
        '  g_appstored_stage.store("app_dl_main_enter", std::memory_order_release);\n'
        '  if (!orig_app_dl_main) return;\n'
        '  NSOperationQueue* queue = NSOperationQueue.currentQueue;\n'
        '  logf("AppInstallDownloadTask ENTER hasHandler=%d hasQueue=%d maxConc=%ld",\n'
        '       handler != nil ? 1 : 0, queue != nil ? 1 : 0,\n'
        '       queue ? static_cast<long>(queue.maxConcurrentOperationCount) : -999L);\n',
        "auth_compat hook_app_dl_main enter log",
    )
    ct = rep1(
        ct,
        'static void hook_app_inst_main(id self, SEL _cmd) {\n',
        'static void (*orig_app_dl_main_ios16)(id, SEL) = nullptr;\n'
        'static void hook_app_dl_main_ios16(id self, SEL _cmd) {\n'
        '  g_appstored_stage.store("app_dl16_enter", std::memory_order_release);\n'
        '  logf("AppInstallDownloadTask.main START");\n'
        '  NSError* prepErr = dd_prepare_app_download(self);\n'
        '  if (prepErr) {\n'
        '    logf("AppInstallDownloadTask.main ABORT err=%s", describe_error_brief(prepErr).UTF8String ?: "?");\n'
        '    dd_unmute_local_transfer(self);\n'
        '    return;\n'
        '  }\n'
        '  g_appstored_stage.store("app_dl16_orig", std::memory_order_release);\n'
        '  if (orig_app_dl_main_ios16) orig_app_dl_main_ios16(self, _cmd);\n'
        '  dd_unmute_local_transfer(self);\n'
        '  g_appstored_stage.store("app_dl16_end", std::memory_order_release);\n'
        '  logf("AppInstallDownloadTask.main END");\n'
        '}\n'
        'static void (*orig_app_pre_main)(id, SEL) = nullptr;\n'
        'static void hook_app_pre_main(id self, SEL _cmd) {\n'
        '  g_appstored_stage.store("app_preamble", std::memory_order_release);\n'
        '  logf("AppInstallPreambleTask.main START");\n'
        '  if (orig_app_pre_main) orig_app_pre_main(self, _cmd);\n'
        '  logf("AppInstallPreambleTask.main END");\n'
        '}\n'
        'static void (*orig_app_postp_main)(id, SEL) = nullptr;\n'
        'static void hook_app_postp_main(id self, SEL _cmd) {\n'
        '  g_appstored_stage.store("app_postprocess", std::memory_order_release);\n'
        '  logf("AppInstallPostProcessTask.main START");\n'
        '  if (orig_app_postp_main) orig_app_postp_main(self, _cmd);\n'
        '  logf("AppInstallPostProcessTask.main END");\n'
        '}\n'
        'static void (*orig_app_post_main)(id, SEL) = nullptr;\n'
        'static void hook_app_post_main(id self, SEL _cmd) {\n'
        '  g_appstored_stage.store("app_postamble", std::memory_order_release);\n'
        '  logf("AppInstallPostambleTask.main START");\n'
        '  if (orig_app_post_main) orig_app_post_main(self, _cmd);\n'
        '  logf("AppInstallPostambleTask.main END");\n'
        '}\n'
        'static __thread int t_in_ix_zip_init = 0;\n'
        'typedef id (*ix_zip_init_fn_t)(__attribute__((ns_consumed)) id, SEL, id, NSUInteger, id, unsigned long long, unsigned long long) __attribute__((ns_returns_retained));\n'
        'static ix_zip_init_fn_t orig_ix_zip_init = nullptr;\n'
        'static id hook_ix_zip_init(__attribute__((ns_consumed)) id self, SEL _cmd, id name,\n'
        '                           NSUInteger client, id opts,\n'
        '                           unsigned long long archiveSize, unsigned long long diskNeeded)\n'
        '    __attribute__((ns_returns_retained)) {\n'
        '  t_in_ix_zip_init++;\n'
        '  id r = orig_ix_zip_init ? orig_ix_zip_init(self, _cmd, name, client, opts, archiveSize, diskNeeded) : nil;\n'
        '  t_in_ix_zip_init--;\n'
        '  logf("IXPromisedStreamingZipTransfer init done ok=%d size=%llu disk=%llu", r != nil ? 1 : 0, archiveSize, diskNeeded);\n'
        '  return r;\n'
        '}\n'
        'static NSString* (*orig_ix_zip_seed_tok)(id, SEL) = nullptr;\n'
        'static NSString* hook_ix_zip_seed_tok(id self, SEL _cmd) {\n'
        '  NSString* tok = orig_ix_zip_seed_tok ? orig_ix_zip_seed_tok(self, _cmd) : nil;\n'
        '  if (t_in_ix_zip_init > 0 && (!tok || ![tok isKindOfClass:[NSString class]] || tok.length == 0)) {\n'
        '    logf("IXPromisedStreamingZipTransferSeed empty sandboxExtensionToken -> placeholder (iOS 16 fsrep fix)");\n'
        '    return @"hakios-no-sandbox";\n'
        '  }\n'
        '  return tok;\n'
        '}\n'
        'static BOOL hook_mi_validate_itunes_metadata(id self, SEL _cmd, NSError** errorOut) {\n'
        '  (void)self; (void)_cmd;\n'
        '  if (errorOut) *errorOut = nil;\n'
        '  return YES;\n'
        '}\n'
        'static void hook_app_inst_main(id self, SEL _cmd) {\n'
        '  g_appstored_stage.store("app_inst_main_enter", std::memory_order_release);\n',
        "auth_compat iOS 16 AppInstall*Task main hooks",
    )
    ct = rep1(
        ct,
        '        added += hook_method("PurchaseImportTask", "main", false, (IMP)hook_import_purchase_main, (IMP*)&orig_import_purchase_main);\n'
        '        added += hook_method("AppInstallDownloadTask", "mainWithCompletionHandler:", false, (IMP)hook_app_dl_main, (IMP*)&orig_app_dl_main);\n'
        '        added += hook_method("ASDProgress", "setInstallCompletedUnitCount:", false, (IMP)hook_asd_set_install_units, (IMP*)&orig_asd_set_install_units);\n'
        '        added += hook_method("ASDProgress", "setPhase:", false, (IMP)hook_asd_set_phase, (IMP*)&orig_asd_set_phase);\n'
        '        added += hook_method("_TtC9appstored12AssetPromise", "setProgress:", false, (IMP)hook_asset_set_progress, (IMP*)&orig_asset_set_progress);\n'
        '        added += hook_method("AppInstallInstallTask", "main", false, (IMP)hook_app_inst_main, (IMP*)&orig_app_inst_main);\n',
        '        added += hook_method_checked("PurchaseImportTask", "main", false, (IMP)hook_import_purchase_main, (IMP*)&orig_import_purchase_main, "v16@0:8");\n'
        '        added += hook_method_checked("AppInstallDownloadTask", "mainWithCompletionHandler:", false, (IMP)hook_app_dl_main, (IMP*)&orig_app_dl_main, "v24@0:8@?16");\n'
        '        added += hook_method_checked("AppInstallDownloadTask", "main", false, (IMP)hook_app_dl_main_ios16, (IMP*)&orig_app_dl_main_ios16, "v16@0:8");\n'
        '        added += hook_method_checked("AppInstallPreambleTask", "main", false, (IMP)hook_app_pre_main, (IMP*)&orig_app_pre_main, "v16@0:8");\n'
        '        added += hook_method_checked("AppInstallPostProcessTask", "main", false, (IMP)hook_app_postp_main, (IMP*)&orig_app_postp_main, "v16@0:8");\n'
        '        added += hook_method_checked("AppInstallPostambleTask", "main", false, (IMP)hook_app_post_main, (IMP*)&orig_app_post_main, "v16@0:8");\n'
        '        added += hook_method("NSFileManager", "fileSystemRepresentationWithPath:", false, (IMP)hook_fm_fsrep, (IMP*)&orig_fm_fsrep);\n'
        '        added += hook_method_checked("IXPromisedStreamingZipTransfer", "initWithName:client:streamingZipOptions:archiveSize:diskSpaceNeeded:", false, (IMP)hook_ix_zip_init, (IMP*)&orig_ix_zip_init, nullptr);\n'
        '        added += hook_method_checked("IXPromisedStreamingZipTransferSeed", "sandboxExtensionToken", false, (IMP)hook_ix_zip_seed_tok, (IMP*)&orig_ix_zip_seed_tok, "@16@0:8");\n'
        '        if (access(idroid_jbpath("/var/db/idroid-auth/disable_progress_hooks"), F_OK) != 0) {\n'
        '          added += hook_method_checked("ASDProgress", "setInstallCompletedUnitCount:", false, (IMP)hook_asd_set_install_units, (IMP*)&orig_asd_set_install_units, "v24@0:8q16");\n'
        '          added += hook_method_checked("ASDProgress", "setPhase:", false, (IMP)hook_asd_set_phase, (IMP*)&orig_asd_set_phase, "v24@0:8q16");\n'
        '          added += hook_method_checked("_TtC9appstored12AssetPromise", "setProgress:", false, (IMP)hook_asset_set_progress, (IMP*)&orig_asset_set_progress, "v24@0:8@?16");\n'
        '        }\n'
        '        added += hook_method_checked("AppInstallInstallTask", "main", false, (IMP)hook_app_inst_main, (IMP*)&orig_app_inst_main, "v16@0:8");\n',
        "auth_compat ABI-checked appstored hooks",
    )
    ct = rep1(
        ct,
        '  g_is_installd = (strcmp(g_proc, "installd") == 0);\n',
        '  g_is_installd = (strcmp(g_proc, "installd") == 0);\n'
        '  const bool is_mi_helper = (strcmp(g_proc, "com.apple.MobileInstallationHelperService") == 0);\n',
        "auth_compat is_mi_helper flag",
    )
    ct = rep1(
        ct,
        '  if (!g_is_auth_proc && !g_is_store_proc && !g_is_installd) return;\n',
        '  if (!g_is_auth_proc && !g_is_store_proc && !g_is_installd && !is_mi_helper) return;\n',
        "auth_compat allow is_mi_helper",
    )
    ct = rep1(
        ct,
        '  install_all_hooks();\n'
        '  if (!g_is_mad) {\n',
        '  if (is_mi_helper) return;\n'
        '  install_all_hooks();\n'
        '  if (!g_is_mad) {\n',
        "auth_compat mi_helper function_hooks only",
    )
    ct = rep1(
        ct,
        '  if (g_is_installd) {\n'
        '    added += hook_method("MICodeSigningVerifier", "_validateSignatureAndCopyInfoForURL:withOptions:error:",\n'
        '                         true, (IMP)hook_mi_validate_sig, (IMP*)&orig_mi_validate_sig);\n'
        '  }\n',
        '  if (g_is_installd) {\n'
        '    added += hook_method_checked("MICodeSigningVerifier", "_validateSignatureAndCopyInfoForURL:withOptions:error:",\n'
        '                                 true, (IMP)hook_mi_validate_sig, (IMP*)&orig_mi_validate_sig, nullptr);\n'
        '    bool itunes_meta_hooked = hook_method_checked("MIInstallableBundle", "_validateITunesMetadataOptionWithError:",\n'
        '                                                  false, (IMP)hook_mi_validate_itunes_metadata, nullptr, nullptr);\n'
        '    if (!itunes_meta_hooked) {\n'
        '      itunes_meta_hooked = hook_method_checked("MIInstaller", "_validateITunesMetadataOptionWithError:",\n'
        '                                               false, (IMP)hook_mi_validate_itunes_metadata, nullptr, nullptr);\n'
        '    }\n'
        '    added += itunes_meta_hooked ? 1 : 0;\n'
        '  }\n',
        "auth_compat installd HOOK_ABI and PR54 iTunesMetadata check",
    )
    ct = rep1(
        ct,
        '  if (g_is_store_proc) load_storefront();\n',
        '  if (g_is_store_proc) load_storefront();\n'
        '  if (g_is_appstored) install_appstored_crash_logger();\n',
        "auth_compat init appstored crash logger",
    )

    # r71: WeatherKit synchronous Mescal signing (+[AMSMescal signatureFromData:type:bag:error:])
    # and kStoreProcs inclusion for com.apple.weatherkit.authservice (mirroring hakios-xnu-kernel ca47162).
    ct = rep1(
        ct,
        '  return orig_mescal_sig_promise ? orig_mescal_sig_promise(self, _cmd, data, type, bag) : nil;\n}\n',
        '  return orig_mescal_sig_promise ? orig_mescal_sig_promise(self, _cmd, data, type, bag) : nil;\n}\n\n'
        'static id (*orig_mescal_sig_sync)(id, SEL, id, NSInteger, id, NSError* __autoreleasing*) = nullptr;\n'
        'static id hook_mescal_sig_sync(id self, SEL _cmd, id data, NSInteger type, id bag, NSError* __autoreleasing* error) {\n'
        '  if ([data isKindOfClass:[NSData class]]) {\n'
        '    NSData* sig = fetch_mescal_signature(data);\n'
        '    if (sig) {\n'
        '      if (error) *error = nil;\n'
        '      return sig;\n'
        '    }\n'
        '  }\n'
        '  return orig_mescal_sig_sync ? orig_mescal_sig_sync(self, _cmd, data, type, bag, error) : nil;\n'
        '}\n',
        "auth_compat hook_mescal_sig_sync",
    )
    ct = rep1(
        ct,
        '    added += hook_method("AMSMescal", "signaturePromiseFromData:type:bag:", true, (IMP)hook_mescal_sig_promise, (IMP*)&orig_mescal_sig_promise);\n',
        '    added += hook_method("AMSMescal", "signaturePromiseFromData:type:bag:", true, (IMP)hook_mescal_sig_promise, (IMP*)&orig_mescal_sig_promise);\n'
        '    added += hook_method("AMSMescal", "signatureFromData:type:bag:error:", true, (IMP)hook_mescal_sig_sync, (IMP*)&orig_mescal_sig_sync);\n',
        "auth_compat install signatureFromData hook",
    )
    ct = rep1(
        ct,
        '      "WeatherWidget", "Stocks", "Music", "accountsd",',
        '      "WeatherWidget", "com.apple.weatherkit.authservice", "Stocks", "Music", "accountsd",',
        "auth_compat weatherkit authservice proc",
    )

    # r68: skip IXPromisedStreamingZipTransfer stand-in promise on iOS < 17 (crashes InstallCoordination
    # with fileSystemRepresentationWithPath:"" on iOS 16.5 when streamingZipOptions is empty)
    ct = rep1(
        ct,
        'static id<IDroidZipPromise> dd_start_home_progress(id dlTask, uint64_t total) {\n',
        'static id<IDroidZipPromise> dd_start_home_progress(id dlTask, uint64_t total) {\n'
        '  if (kCFCoreFoundationVersionNumber < 2000.0) {\n'
        '    (void)dlTask; (void)total;\n'
        '    logf("home screen progress skipped on iOS < 17 (InstallCoordination fsrep guard)");\n'
        '    return nil;\n'
        '  }\n',
        "auth_compat guard dd_start_home_progress on iOS < 17",
    )
    ct = rep1(
        ct,
        '  if (![(id<IDroidInstallCoordinator>)coordinator setAppAssetPromise:promise error:&error]) {\n',
        '  BOOL okPromise = NO;\n'
        '  @try { okPromise = [(id<IDroidInstallCoordinator>)coordinator setAppAssetPromise:promise error:&error]; }\n'
        '  @catch (NSException* ex) { logf("home screen progress exception %s", ex.reason.UTF8String ?: "?"); return nil; }\n'
        '  if (!okPromise) {\n',
        "auth_compat try-catch setAppAssetPromise",
    )
    # r68: also log first source_total seen in dd_fairplay_prepare_asset
    ct = rep1(
        ct,
        '      if (percent != shown) {\n'
        '        if (shown < 0) homePromise = dd_start_home_progress(dlTask, total);\n',
        '      if (percent != shown) {\n'
        '        if (shown < 0) {\n'
        '          logf("FairPlay asset downloading item=%llu id=%s total=%llu", static_cast<unsigned long long>(itemId), assetId.UTF8String ?: "?", static_cast<unsigned long long>(total));\n'
        '          homePromise = dd_start_home_progress(dlTask, total);\n'
        '        }\n',
        "auth_compat log first source_total",
    )
    # r68: also log completion of dd_prepare_app_download rewrite
    ct = rep1(
        ct,
        '        if (!abortError && !fairplayDone && dpLen > 0 && haveAsset) {\n',
        '        if (fairplayDone) {\n'
        '          logf("AppInstallDownloadTask package rewritten -> local fairplayd asset item=%llu", static_cast<unsigned long long>(itemId));\n'
        '        }\n'
        '        if (!abortError && !fairplayDone && dpLen > 0 && haveAsset) {\n',
        "auth_compat log rewrite completion",
    )
    # r68: allow r67->r68 without reusing stale .r67_done (build_r68_llvm18.py sets .r68_done)

    cp.write_text(ct, encoding="utf-8")
    print("Patched src/auth_compat.mm")

    # ---- 5. src/function_hooks.mm (r70: clonefile/fclonefileat ENOTSUP fallback for UFS) ----
    fh_path = root / "src/function_hooks.mm"
    if fh_path.exists():
        fht = fh_path.read_text(encoding="utf-8")
        fht = rep1(
            fht,
            '#include <atomic>\n',
            '#include <atomic>\n'
            '#include <dirent.h>\n'
            '#include <errno.h>\n'
            '#include <fcntl.h>\n'
            '#include <limits.h>\n'
            '#include <stdlib.h>\n'
            '#include <sys/stat.h>\n'
            '#include <unistd.h>\n',
            "function_hooks UFS includes",
        )
        clone_helpers = r'''
// --- clonefile / fclonefileat ENOTSUP fallback for UFS-backed /private/var (HakiOS K20 Pro) ---
static constexpr uint32_t kCloneNoFollow = 0x0001u;
static constexpr uint32_t kCloneNoOwnerCopy = 0x0002u;
static int (*orig_clonefile)(const char *, const char *, uint32_t) = NULL;
static int (*orig_fclonefileat)(int, int, const char *, uint32_t) = NULL;
static __thread int t_in_clonefile = 0;
static std::atomic<uint32_t> g_clone_fb_count{0};

static int copy_entry_no_clone(const char *src, const char *dst, uint32_t flags) {
  struct stat st{};
  int s_rc = (flags & kCloneNoFollow) ? lstat(src, &st) : stat(src, &st);
  if (s_rc != 0) return -1;

  struct stat dst_st{};
  if (lstat(dst, &dst_st) == 0) {
    errno = EEXIST;
    return -1;
  }

  const bool copy_owner = ((flags & kCloneNoOwnerCopy) == 0) && (geteuid() == 0);
  const mode_t target_mode = static_cast<mode_t>(st.st_mode & (copy_owner ? 07777 : 0777));
  struct timespec ts[2] = {st.st_atimespec, st.st_mtimespec};

  if (S_ISLNK(st.st_mode)) {
    char linkbuf[PATH_MAX];
    ssize_t llen = readlink(src, linkbuf, sizeof(linkbuf) - 1);
    if (llen < 0) return -1;
    linkbuf[llen] = '\0';
    if (symlink(linkbuf, dst) != 0) return -1;
    if (copy_owner) (void)lchown(dst, st.st_uid, st.st_gid);
    (void)utimensat(AT_FDCWD, dst, ts, AT_SYMLINK_NOFOLLOW);
    return 0;
  }

  if (S_ISDIR(st.st_mode)) {
    if (mkdir(dst, static_cast<mode_t>((st.st_mode & 0777) | 0700)) != 0) return -1;
    DIR *dp = opendir(src);
    if (!dp) return -1;
    int rc = 0;
    int saved_err = 0;
    struct dirent *de = nullptr;
    while ((de = readdir(dp)) != nullptr) {
      if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
      char csrc[PATH_MAX], cdst[PATH_MAX];
      int n1 = snprintf(csrc, sizeof(csrc), "%s/%s", src, de->d_name);
      int n2 = snprintf(cdst, sizeof(cdst), "%s/%s", dst, de->d_name);
      if (n1 < 0 || n1 >= static_cast<int>(sizeof(csrc)) ||
          n2 < 0 || n2 >= static_cast<int>(sizeof(cdst))) {
        rc = -1;
        saved_err = ENAMETOOLONG;
        break;
      }
      if (copy_entry_no_clone(csrc, cdst, flags) != 0) {
        rc = -1;
        saved_err = errno;
        break;
      }
    }
    closedir(dp);
    if (rc != 0) {
      errno = saved_err;
      return -1;
    }
    if (copy_owner) (void)chown(dst, st.st_uid, st.st_gid);
    (void)chmod(dst, target_mode);
    (void)utimensat(AT_FDCWD, dst, ts, 0);
    return 0;
  }

  if (S_ISREG(st.st_mode)) {
    int sfd = open(src, O_RDONLY | ((flags & kCloneNoFollow) ? O_NOFOLLOW : 0));
    if (sfd < 0) return -1;
    int dfd = open(dst, O_WRONLY | O_CREAT | O_EXCL, static_cast<mode_t>(st.st_mode & 0777));
    if (dfd < 0) {
      int e = errno;
      close(sfd);
      errno = e;
      return -1;
    }
    constexpr size_t kBufSz = 262144;
    uint8_t *buf = static_cast<uint8_t *>(malloc(kBufSz));
    if (!buf) {
      int e = errno;
      close(dfd);
      close(sfd);
      unlink(dst);
      errno = e;
      return -1;
    }
    int rc = 0;
    int saved_err = 0;
    for (;;) {
      ssize_t r = read(sfd, buf, kBufSz);
      if (r < 0) {
        if (errno == EINTR) continue;
        rc = -1;
        saved_err = errno;
        break;
      }
      if (r == 0) break;
      ssize_t off = 0;
      while (off < r) {
        ssize_t w = write(dfd, buf + off, static_cast<size_t>(r - off));
        if (w < 0) {
          if (errno == EINTR) continue;
          rc = -1;
          saved_err = errno;
          break;
        }
        off += w;
      }
      if (rc != 0) break;
    }
    free(buf);
    if (rc == 0) {
      if (copy_owner) (void)fchown(dfd, st.st_uid, st.st_gid);
      (void)fchmod(dfd, target_mode);
      (void)futimens(dfd, ts);
    }
    close(sfd);
    if (close(dfd) != 0 && rc == 0) {
      rc = -1;
      saved_err = errno;
    }
    if (rc != 0) {
      unlink(dst);
      errno = saved_err;
      return -1;
    }
    return 0;
  }

  errno = ENOTSUP;
  return -1;
}

static void log_clone_fb(const char *tag, int rc, int err, const char *src, const char *dst) {
  uint32_t n = g_clone_fb_count.fetch_add(1, std::memory_order_relaxed) + 1;
  if (n <= 5 || (n % 200) == 0) {
    char msg[384];
    snprintf(msg, sizeof(msg), "%s ENOTSUP->copy #%u rc=%d err=%d src=%.100s dst=%.100s",
             tag, n, rc, err, src ? src : "?", dst ? dst : "?");
    auth_compat_log_cstr(msg);
  }
}

static int hook_clonefile(const char *src, const char *dst, uint32_t flags) {
  int rc = orig_clonefile ? orig_clonefile(src, dst, flags) : -1;
  if (rc == 0 || t_in_clonefile > 0) return rc;
  if (errno != ENOTSUP && errno != EOPNOTSUPP) return rc;
  if (!src || !dst) return rc;
  t_in_clonefile++;
  int fb = copy_entry_no_clone(src, dst, flags);
  int fe = fb == 0 ? 0 : errno;
  t_in_clonefile--;
  log_clone_fb("clonefile", fb, fe, src, dst);
  if (fb != 0) errno = fe;
  return fb;
}

static int hook_fclonefileat(int srcfd, int dst_dirfd, const char *dst, uint32_t flags) {
  int rc = orig_fclonefileat ? orig_fclonefileat(srcfd, dst_dirfd, dst, flags) : -1;
  if (rc == 0 || t_in_clonefile > 0) return rc;
  if (errno != ENOTSUP && errno != EOPNOTSUPP) return rc;
  if (!dst) return rc;
  char src_path[PATH_MAX];
  char dst_path[PATH_MAX];
  if (fcntl(srcfd, F_GETPATH, src_path) != 0) return rc;
  if (dst[0] == '/') {
    if (strlen(dst) >= sizeof(dst_path)) { errno = ENAMETOOLONG; return -1; }
    strcpy(dst_path, dst);
  } else {
    char ddir[PATH_MAX];
    if (dst_dirfd == AT_FDCWD) {
      if (!getcwd(ddir, sizeof(ddir))) return rc;
    } else if (fcntl(dst_dirfd, F_GETPATH, ddir) != 0) {
      return rc;
    }
    int n = snprintf(dst_path, sizeof(dst_path), "%s/%s", ddir, dst);
    if (n < 0 || n >= static_cast<int>(sizeof(dst_path))) { errno = ENAMETOOLONG; return -1; }
  }
  t_in_clonefile++;
  int fb = copy_entry_no_clone(src_path, dst_path, flags);
  int fe = fb == 0 ? 0 : errno;
  t_in_clonefile--;
  log_clone_fb("fclonefileat", fb, fe, src_path, dst_path);
  if (fb != 0) errno = fe;
  return fb;
}
'''
        fht = rep1(
            fht,
            '// --- Installation ---\n',
            clone_helpers + '\n// --- Installation ---\n',
            "function_hooks clonefile helpers",
        )
        fht = rep1(
            fht,
            '  const bool store = in_list(process, kStoreProcs, sizeof(kStoreProcs) / sizeof(kStoreProcs[0]));\n'
            '  if (!keychain && !store) return 0;\n',
            '  static const char *const kInstallProcs[] = {\n'
            '      "installd", "com.apple.MobileInstallationHelperService",\n'
            '  };\n'
            '  const bool store = in_list(process, kStoreProcs, sizeof(kStoreProcs) / sizeof(kStoreProcs[0]));\n'
            '  const bool inst = in_list(process, kInstallProcs, sizeof(kInstallProcs) / sizeof(kInstallProcs[0]));\n'
            '  if (!keychain && !store && !inst) return 0;\n',
            "function_hooks kInstallProcs",
        )
        fht = rep1(
            fht,
            '  return installed;\n}\n',
            '  if (inst) {\n'
            '    void *cf_sym = dlsym(RTLD_DEFAULT, "clonefile");\n'
            '    if (cf_sym) add(cf_sym, (void *)&hook_clonefile, (void **)&orig_clonefile);\n'
            '    void *fca_sym = dlsym(RTLD_DEFAULT, "fclonefileat");\n'
            '    if (fca_sym) add(fca_sym, (void *)&hook_fclonefileat, (void **)&orig_fclonefileat);\n'
            '  }\n'
            '  return installed;\n}\n',
            "function_hooks install clonefile hooks",
        )
        fh_path.write_text(fht, encoding="utf-8")
        print("Patched src/function_hooks.mm")

    # ---- 6. src/idroid_fairplayd.mm (r66 download start/progress observability) ----
    fp_path = root / "src/idroid_fairplayd.mm"
    if fp_path.exists():
        ft = fp_path.read_text(encoding="utf-8")
        old_dl_prog = (
            '    auto on_progress = [&](uint64_t received, uint64_t total) {\n'
            '      job.source_received = received;\n'
            '      job.source_total = total;\n'
            '      update_job_if_active(id, job);\n'
            '    };\n'
            '    auto is_cancelled = [&]() { return !job_is_active(id); };\n'
            '    bool downloaded = download_to_file(url_text, headers, source, on_progress, is_cancelled, &err);\n'
        )
        new_dl_prog = (
            '    int last_pct_bucket = -1;\n'
            '    auto on_progress = [&](uint64_t received, uint64_t total) {\n'
            '      job.source_received = received;\n'
            '      job.source_total = total;\n'
            '      update_job_if_active(id, job);\n'
            '      if (total > 0) {\n'
            '        int pct = static_cast<int>((received * 100ULL) / total);\n'
            '        int bucket = (last_pct_bucket < 0) ? 0 : (pct / 10);\n'
            '        if (last_pct_bucket < 0 || (bucket > last_pct_bucket && bucket >= 1 && bucket <= 9)) {\n'
            '          last_pct_bucket = bucket;\n'
            '          logf("DLPROG id=%s item=%llu pct=%d recv=%llu total=%llu", id.c_str(),\n'
            '               static_cast<unsigned long long>(item_id), pct,\n'
            '               static_cast<unsigned long long>(received),\n'
            '               static_cast<unsigned long long>(total));\n'
            '        }\n'
            '      }\n'
            '    };\n'
            '    auto is_cancelled = [&]() { return !job_is_active(id); };\n'
            '    NSString* dlHost = [NSURL URLWithString:[NSString stringWithUTF8String:url_text.c_str()]].host;\n'
            '    logf("DLSTRT id=%s item=%llu bundle=%s host=%s", id.c_str(),\n'
            '         static_cast<unsigned long long>(item_id), bundle_id.c_str(),\n'
            '         dlHost.UTF8String ?: "?");\n'
            '    bool downloaded = download_to_file(url_text, headers, source, on_progress, is_cancelled, &err);\n'
        )
        ft = rep1(ft, old_dl_prog, new_dl_prog, "fairplayd DLSTRT/DLPROG")
        # r68: deduplicate running/ready FairPlay jobs for the same item_id so appstored restarts
        # or retries reuse the in-flight download instead of exhausting kMaxRunningJobs=4.
        old_queue_blk = (
            '        cleanup_jobs(false);\n'
            '        size_t running = 0;\n'
            '        {\n'
            '          std::lock_guard<std::mutex> lk(g_jobs_mu);\n'
            '          for (const auto& kv : g_jobs) {\n'
            '            if (kv.second.state == "running") ++running;\n'
            '          }\n'
            '        }\n'
            '        if (running >= kMaxRunningJobs) {\n'
        )
        new_queue_blk = (
            '        cleanup_jobs(false);\n'
            '        uint64_t req_item_id = body[@"item_id"] ? parse_u64_obj(body[@"item_id"]) : 0;\n'
            '        size_t running = 0;\n'
            '        std::string reuse_id, reuse_state;\n'
            '        {\n'
            '          std::lock_guard<std::mutex> lk(g_jobs_mu);\n'
            '          for (auto& kv : g_jobs) {\n'
            '            if (kv.second.state == "running") ++running;\n'
            '            if (req_item_id > 0 && kv.second.item_id == req_item_id &&\n'
            '                (kv.second.state == "running" || kv.second.state == "ready")) {\n'
            '              reuse_id = kv.first;\n'
            '              reuse_state = kv.second.state;\n'
            '              kv.second.last_access_ms = now_ms();\n'
            '              break;\n'
            '            }\n'
            '          }\n'
            '        }\n'
            '        if (!reuse_id.empty()) {\n'
            '          for (auto& s : sinfs) ipa::secure_zero(s);\n'
            '          logf("REUSE  id=%s item=%llu state=%s", reuse_id.c_str(),\n'
            '               static_cast<unsigned long long>(req_item_id), reuse_state.c_str());\n'
            '          reply_json(fd, 200, "OK", @{@"ok": @YES,\n'
            '                                       @"id": [NSString stringWithUTF8String:reuse_id.c_str()],\n'
            '                                       @"state": [NSString stringWithUTF8String:reuse_state.c_str()]});\n'
            '        } else if (running >= kMaxRunningJobs) {\n'
        )
        ft = rep1(ft, old_queue_blk, new_queue_blk, "fairplayd reuse existing item job")
        fp_path.write_text(ft, encoding="utf-8")
        print("Patched src/idroid_fairplayd.mm")

if __name__ == "__main__":
    main()
