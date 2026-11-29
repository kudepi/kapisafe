"""KapiSafe komut satırı arayüzü.

Komutlar:
    kapisafe scan <yol|.zip> [--verify] [--html R] [--json J] [--sarif S] [--fail-on high|medium|low]
                  [--baseline B] [--write-baseline B] [--rules .kapisafe.toml] [--kvkk-draft T.md]
    kapisafe watch <yol> [--interval 3]   (klasörü sürekli izler, yalnız YENİ bulguları bildirir)
    kapisafe search-github "<GitHub arama sorgusu>" --token <kendi-token'ın>   (GitHub'ın resmî genel kod aramasında hedefli tarama)
    kapisafe ui                            (web arayüzünü başlatır, Streamlit)
    kapisafe scan-repo <genel-github-url> [--no-history] [--html R]
    kapisafe check-key "<anahtar>" [--secret "<aws-secret>"]
    kapisafe hook            (git pre-commit: staged değişiklikleri tarar)
    kapisafe install-hook    (bu depoya pre-commit kancasını kurar)
"""

import argparse
import json
import os
import stat
import sys

from . import __version__, baseline, detectors, osint, remediation, report, risk, sarif, scanner, verifiers

RANK = {"low": 1, "medium": 2, "high": 3}
COLORS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[34m"}
RESET = "\033[0m"


def _c(level, text):
    return f"{COLORS[level]}{text}{RESET}" if sys.stdout.isatty() else text


def _print_findings(findings):
    if not findings:
        print("  (bulgu yok)")
        return
    order = sorted(findings, key=lambda f: -RANK[f.confidence])
    for f in order:
        st = ""
        if f.verified:
            st = {True: "  ← CANLI!", False: "  (iptal/geçersiz)", None: "  (doğrulanamadı)"}[f.verified.get("live")]
        who = f"  [{f.extra['author']}, {f.extra['date'][:10]}]" if f.extra and f.extra.get("author") else ""
        print(f"  [{_c(f.confidence, f.confidence.upper().ljust(6))}] {f.label:42} {f.redacted():20} {f.file}:{f.line}{who}{st}")


def _verify_findings(findings):
    n = 0
    for f in findings:
        if f.category == "secret" and f.type in verifiers.VERIFIERS and f.type != "aws_access_key":
            f.verified = verifiers.verify(f.type, f.match)
            n += 1
    return n


def _summary(result):
    sc = risk.score(result.findings)
    name, _ = risk.level(sc)
    print(f"  Risk skoru          : {sc}/100 ({name})")
    print(f"  Sır/anahtar bulgusu : {len(result.secret_findings)}")
    print(f"  Kişisel veri bulgusu: {len(result.pii_findings)}")
    live = [f for f in result.findings if f.verified and f.verified.get("live") is True]
    if live:
        print(_c("high", f"  CANLI anahtar       : {len(live)}  ← ACİL iptal et"))


def _outputs(result, args):
    if getattr(args, "html", None):
        report.write_report(result, args.html)
        print(f"HTML rapor : {args.html}")
    if getattr(args, "json", None):
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump([{k: v for k, v in f.__dict__.items() if k != "match"} | {"redacted": f.redacted()}
                       for f in result.findings], fh, ensure_ascii=False, indent=2)
        print(f"JSON rapor : {args.json}")
    if getattr(args, "kvkk_draft", None):
        with open(args.kvkk_draft, "w", encoding="utf-8") as fh:
            fh.write(remediation.kvkk_draft(result))
        print(f"KVKK taslağı: {args.kvkk_draft}")
    if getattr(args, "sarif", None):
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(sarif.to_sarif(result), fh, ensure_ascii=False, indent=2)
        print(f"SARIF rapor: {args.sarif}")


def _exit_code(result, fail_on):
    if not fail_on:
        return 0
    limit = RANK[fail_on]
    return 1 if any(RANK[f.confidence] >= limit for f in result.findings) else 0


def _apply_common(result, args):
    if getattr(args, "write_baseline", None):
        n = baseline.write(result.findings, args.write_baseline)
        print(f"Baseline yazıldı ({n} kayıt): {args.write_baseline}")
    if getattr(args, "baseline", None):
        before = len(result.findings)
        result.findings = baseline.filter_new(result.findings, baseline.load(args.baseline))
        print(f"Baseline: {before - len(result.findings)} bilinen bulgu gizlendi, {len(result.findings)} yeni.")


def _load_rules(args):
    path = getattr(args, "rules", None) or (".kapisafe.toml" if os.path.exists(".kapisafe.toml") else None)
    if path:
        n = detectors.load_custom_rules(path)
        print(f"{n} özel kural yüklendi: {path}")


def cmd_scan(args):
    _load_rules(args)
    if args.path.lower().endswith(".zip") and os.path.isfile(args.path):
        result = scanner.scan_zip(args.path)
    else:
        result = scanner.scan_path(args.path)
    _apply_common(result, args)
    if args.verify:
        n = _verify_findings(result.findings)
        print(f"{n} anahtar sağlayıcının resmî API'sine sorularak doğrulandı.")
    print(f"\nTarama tamamlandı: {args.path}")
    _summary(result)
    print()
    _print_findings(result.findings)
    _outputs(result, args)
    sys.exit(_exit_code(result, args.fail_on))


def cmd_scan_repo(args):
    try:
        result = scanner.scan_public_github_repo(args.url, history=not args.no_history)
    except (RuntimeError, ValueError) as e:
        print(f"Hata: {e}", file=sys.stderr)
        sys.exit(2)
    _apply_common(result, args)
    print(f"\nGenel depo tarandı: {args.url}")
    _summary(result)
    print()
    _print_findings(result.findings)
    _outputs(result, args)
    sys.exit(_exit_code(result, args.fail_on))


def cmd_check_key(args):
    findings = scanner.check_single_key(args.key)
    if not findings:
        print("Bu metinde tanınan bir anahtar deseni bulunamadı.")
        print("(Bu, anahtarın geçersiz olduğu anlamına gelmez — yalnızca bilinen bir servis imzasına uymuyor.)")
        return
    for f in findings:
        print(f"\n— {f.label} ({f.confidence} güven) —")
        print(f"  Değer: {f.redacted()}")
        v = verifiers.verify(f.type, f.match, secret=args.secret)
        if v["live"] is True:
            print(_c("high", "  Durum: CANLI — bu anahtar şu anda çalışıyor"))
            print(f"  Kimlik: {v['identity']}")
            print("  Erişebildikleri:")
            for c in v["capabilities"]:
                print(f"    - {c}")
        elif v["live"] is False:
            print("  Durum: GEÇERSİZ / İPTAL EDİLMİŞ")
        else:
            print(f"  Durum: kontrol edilemedi ({v['raw_note']})")
        print(f"  Ne yapmalı: {remediation.advice_for(f.type)}")


def cmd_hook(args):
    result = scanner.scan_staged()
    bad = [f for f in result.findings if f.confidence == "high" and f.category == "secret"]
    if not bad:
        return
    print("\nKapiSafe: commit engellendi — yüksek riskli sır bulundu:\n", file=sys.stderr)
    for f in bad:
        print(f"  {f.label}  {f.redacted()}  {f.file}:{f.line}", file=sys.stderr)
    print("\nAnahtarı koddan çıkar (ve iptal et). Yanlış alarmsa satıra  # kapisafe:ignore  ekle.", file=sys.stderr)
    sys.exit(1)


def cmd_install_hook(args):
    hook = os.path.join(".git", "hooks", "pre-commit")
    if not os.path.isdir(".git"):
        print("Hata: burası bir git deposu değil.", file=sys.stderr)
        sys.exit(2)
    with open(hook, "w") as fh:
        fh.write("#!/bin/sh\nkapisafe hook\n")
    os.chmod(hook, os.stat(hook).st_mode | stat.S_IEXEC)
    print(f"Pre-commit kancası kuruldu: {hook}")


def cmd_search_github(args):
    try:
        hits = osint.search_public_code(args.query, args.token, max_results=args.limit)
    except (ValueError, RuntimeError) as e:
        print(f"Hata: {e}", file=sys.stderr)
        sys.exit(2)
    total = sum(len(h.findings) for h in hits)
    print(f"\n{len(hits)} dosya tarandı, {total} bulgu.\n")
    for h in hits:
        if not h.findings:
            continue
        print(f"— {h.repo}/{h.path}")
        print(f"  {h.html_url}")
        _print_findings(h.findings)
        print()


def cmd_watch(args):
    print(f"İzleniyor: {args.path}  (durdurmak için Ctrl+C)")

    def on_new(findings):
        print(_c("high", "\n● Yeni bulgu:"))
        _print_findings(findings)

    try:
        scanner.watch(args.path, on_new, interval=args.interval)
    except KeyboardInterrupt:
        print("\nİzleme durduruldu.")


def cmd_ui(args):
    import subprocess
    app = os.path.join(os.path.dirname(__file__), "web", "app.py")
    cmd = [sys.executable, "-m", "streamlit", "run", app,
           "--theme.base", "dark", "--theme.primaryColor", "#ff7a1a",
           "--theme.backgroundColor", "#0b0e14", "--theme.secondaryBackgroundColor", "#12161f",
           "--theme.textColor", "#d7dce3", "--server.headless", "true",
           "--browser.gatherUsageStats", "false"]
    if args.port:
        cmd += ["--server.port", str(args.port)]
    try:
        subprocess.run(cmd, check=True)
    except FileNotFoundError:
        print("Streamlit kurulu değil:  pip install \"kapisafe[ui]\"", file=sys.stderr)
        sys.exit(2)
    except subprocess.CalledProcessError:
        print("Streamlit başlatılamadı. Kurulum için:  pip install \"kapisafe[ui]\"", file=sys.stderr)
        sys.exit(2)


def main():
    parser = argparse.ArgumentParser(prog="kapisafe", description="Sır / API anahtarı sızıntı tarayıcı (KVKK duyarlı)")
    parser.add_argument("--version", action="version", version=f"kapisafe {__version__}")
    sub = parser.add_subparsers(required=True)

    def reporting(p):
        p.add_argument("--html"); p.add_argument("--json"); p.add_argument("--sarif")
        p.add_argument("--kvkk-draft", dest="kvkk_draft", help="KVKK ihlal bildirim taslağını (.md) yaz")
        p.add_argument("--baseline", help="Bu baseline'daki bilinen bulguları gizle, yalnız yenileri göster")
        p.add_argument("--write-baseline", dest="write_baseline", help="Mevcut bulguları baseline olarak kaydet")
        p.add_argument("--fail-on", choices=["low", "medium", "high"], help="Bu seviyede/üstünde bulgu varsa çıkış kodu 1 (CI için)")

    p = sub.add_parser("scan", help="Yerel klasör veya dosya tara")
    p.add_argument("path")
    p.add_argument("--verify", action="store_true", help="Bulunan anahtarları sağlayıcının resmî API'sine sorup canlı mı diye bak (yalnızca KENDİ kodun için)")
    p.add_argument("--rules", help="Özel kurallar (.kapisafe.toml)")
    reporting(p); p.set_defaults(func=cmd_scan)

    p = sub.add_parser("scan-repo", help="Genel (public) GitHub deposu tara (tüm git geçmişiyle)")
    p.add_argument("url"); p.add_argument("--no-history", action="store_true")
    reporting(p); p.set_defaults(func=cmd_scan_repo)

    p = sub.add_parser("check-key", help="Tek bir anahtarı yapıştırıp sorgula")
    p.add_argument("key"); p.add_argument("--secret", help="AWS gibi çift parçalı anahtarlar için ikinci parça")
    p.set_defaults(func=cmd_check_key)

    p = sub.add_parser("watch", help="Klasörü sürekli izle, yeni bulguları anında bildir")
    p.add_argument("path"); p.add_argument("--interval", type=float, default=3.0)
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("search-github", help="GitHub'ın resmî genel kod aramasında hedefli tara (kendi token'ınla)")
    p.add_argument("query", help='GitHub arama söz dizimi, ör. "SIRKET_API_" in:file')
    p.add_argument("--token", required=True, help="Kendi GitHub Personal Access Token'ın")
    p.add_argument("--limit", type=int, default=30)
    p.set_defaults(func=cmd_search_github)

    p = sub.add_parser("ui", help="Web arayüzünü başlat (Streamlit)")
    p.add_argument("--port", type=int); p.set_defaults(func=cmd_ui)

    sub.add_parser("hook", help="git pre-commit: staged değişiklikleri tara").set_defaults(func=cmd_hook)
    sub.add_parser("install-hook", help="Pre-commit kancasını kur").set_defaults(func=cmd_install_hook)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
