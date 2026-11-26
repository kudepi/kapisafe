"""KapiSafe komut satırı arayüzü.

Kullanım:
    python -m kapisafe.cli scan <klasör-veya-dosya> [--html rapor.html]
    python -m kapisafe.cli scan-repo <genel-github-url> [--html rapor.html]
    python -m kapisafe.cli check-key "<yapıştırılan-anahtar>" [--secret "<aws-secret>"]
"""

import argparse
import json
import sys

from . import scanner, report, verifiers


def _print_findings_table(findings):
    if not findings:
        print("  (bulgu yok)")
        return
    for f in findings:
        print(f"  [{f.confidence.upper():6}] {f.label:40} {f.redacted():20} {f.file}:{f.line}")


def cmd_scan(args):
    result = scanner.scan_path(args.path)
    print(f"\nTarama tamamlandı: {args.path}")
    print(f"  Sır/anahtar bulgusu: {len(result.secret_findings)}")
    print(f"  Kişisel veri bulgusu: {len(result.pii_findings)}\n")
    _print_findings_table(result.findings)
    if args.html:
        report.write_report(result, args.html)
        print(f"\nHTML rapor yazıldı: {args.html}")
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(
                [f.__dict__ for f in result.findings], fh, ensure_ascii=False, indent=2
            )
        print(f"JSON rapor yazıldı: {args.json}")


def cmd_scan_repo(args):
    try:
        result = scanner.scan_public_github_repo(args.url)
    except RuntimeError as e:
        print(f"Hata: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"\nGenel depo tarandı: {args.url}")
    _print_findings_table(result.findings)
    if args.html:
        report.write_report(result, args.html)
        print(f"\nHTML rapor yazıldı: {args.html}")


def cmd_check_key(args):
    findings = scanner.check_single_key(args.key)
    if not findings:
        print("Bu metinde tanınan bir anahtar deseni bulunamadı.")
        print("(Yine de bu, anahtarın geçersiz olduğu anlamına gelmez — yalnızca bilinen bir servis imzasına uymuyor.)")
        return

    for f in findings:
        print(f"\n— {f.label} ({f.confidence} güven) —")
        print(f"  Değer: {f.redacted()}")
        v = verifiers.verify(f.type, f.match, secret=args.secret)
        if v["live"] is True:
            print("  Durum: CANLI — bu anahtar şu anda çalışıyor")
            print(f"  Kimlik: {v['identity']}")
            print("  Erişebildikleri:")
            for c in v["capabilities"]:
                print(f"    - {c}")
        elif v["live"] is False:
            print("  Durum: GEÇERSİZ / İPTAL EDİLMİŞ")
        else:
            print(f"  Durum: kontrol edilemedi ({v['raw_note']})")


def main():
    parser = argparse.ArgumentParser(prog="kapisafe")
    sub = parser.add_subparsers(required=True)

    p_scan = sub.add_parser("scan", help="Yerel klasör veya dosya tara")
    p_scan.add_argument("path")
    p_scan.add_argument("--html")
    p_scan.add_argument("--json")
    p_scan.set_defaults(func=cmd_scan)

    p_repo = sub.add_parser("scan-repo", help="Genel (public) GitHub deposu tara")
    p_repo.add_argument("url")
    p_repo.add_argument("--html")
    p_repo.set_defaults(func=cmd_scan_repo)

    p_key = sub.add_parser("check-key", help="Tek bir anahtarı yapıştırıp sorgula")
    p_key.add_argument("key")
    p_key.add_argument("--secret", help="AWS gibi çift parçalı anahtarlar için ikinci parça")
    p_key.set_defaults(func=cmd_check_key)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
