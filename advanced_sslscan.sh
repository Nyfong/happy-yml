#!/usr/bin/env bash

set -u -o pipefail

SCRIPT_NAME="$(basename "$0")"
VERSION="1.0.0"

OUTPUT_DIR=""
JOBS=4
RETRIES=1
TIMEOUT=5
CONNECT_TIMEOUT=20
SLEEP_MSEC=""
SNI_NAME=""
IP_MODE=""
STARTTLS_MODE=""
SHOW_CERT=0
SHOW_CERTS=0
SHOW_CLIENT_CAS=0
OCSP=0
DRY_RUN=0
QUIET=0

declare -a TARGETS=()
declare -a SSL_ARGS=()
TARGETS_FILE=""

TEXT_DIR=""
XML_DIR=""
ERR_DIR=""
STATUS_DIR=""
CMD_DIR=""

usage() {
  cat <<EOF
Advanced sslscan wrapper with batching, retries, and risk summary.

Usage:
  $SCRIPT_NAME [options] [host[:port] ...]

Targets:
  -t, --target <host[:port]>    Add one target (repeatable)
  -f, --targets-file <file>     Load targets from file (one per line, # comments allowed)

Execution:
  -o, --output-dir <dir>        Output directory (default: sslscan_advanced_<timestamp>)
  -j, --jobs <num>              Parallel scans (default: 4)
  -r, --retries <num>           Retries after first failure (default: 1)
      --timeout <sec>           sslscan socket timeout (default: 5)
      --connect-timeout <sec>   sslscan connect timeout (default: 20)
      --sleep <msec>            Delay between connection requests
      --dry-run                 Print commands and generate skeleton output
  -q, --quiet                   Reduce console output

TLS / connection controls:
      --sni-name <name>         SNI server name
      --ipv4                    Force IPv4
      --ipv6                    Force IPv6
      --starttls <proto>        One of: ftp,imap,irc,ldap,mysql,pop3,psql,smtp,xmpp,rdp,xmpp-server
      --show-certificate        Include full server certificate
      --show-certificates       Include full chain certificates
      --show-client-cas         Show trusted CAs for TLS client auth
      --ocsp                    Request OCSP response

Pass-through sslscan options:
      --sslscan-arg <arg>       Add raw sslscan option (repeatable)
      -- <args...>              Everything after -- is passed to sslscan

Examples:
  $SCRIPT_NAME --target example.com:443
  $SCRIPT_NAME -f targets.txt -j 10 --retries 2 --show-certificates
  $SCRIPT_NAME mail.example.com:25 --starttls smtp --sni-name mail.example.com
  $SCRIPT_NAME api.example.com --sslscan-arg=--tls12 --sslscan-arg=--show-cipher-ids
EOF
}

die() {
  printf '[!] %s\n' "$1" >&2
  exit 1
}

trim() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s' "$value"
}

is_positive_int() {
  [[ "$1" =~ ^[1-9][0-9]*$ ]]
}

is_non_negative_int() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

safe_name() {
  local raw="$1"
  local safe
  safe="$(printf '%s' "$raw" | tr -c 'A-Za-z0-9._-' '_')"
  printf '%s' "$safe"
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -t|--target)
        [[ $# -ge 2 ]] || die "--target requires a value"
        TARGETS+=("$2")
        shift 2
        ;;
      -f|--targets-file)
        [[ $# -ge 2 ]] || die "--targets-file requires a value"
        TARGETS_FILE="$2"
        shift 2
        ;;
      -o|--output-dir)
        [[ $# -ge 2 ]] || die "--output-dir requires a value"
        OUTPUT_DIR="$2"
        shift 2
        ;;
      -j|--jobs)
        [[ $# -ge 2 ]] || die "--jobs requires a value"
        JOBS="$2"
        shift 2
        ;;
      -r|--retries)
        [[ $# -ge 2 ]] || die "--retries requires a value"
        RETRIES="$2"
        shift 2
        ;;
      --timeout)
        [[ $# -ge 2 ]] || die "--timeout requires a value"
        TIMEOUT="$2"
        shift 2
        ;;
      --connect-timeout)
        [[ $# -ge 2 ]] || die "--connect-timeout requires a value"
        CONNECT_TIMEOUT="$2"
        shift 2
        ;;
      --sleep)
        [[ $# -ge 2 ]] || die "--sleep requires a value"
        SLEEP_MSEC="$2"
        shift 2
        ;;
      --sni-name)
        [[ $# -ge 2 ]] || die "--sni-name requires a value"
        SNI_NAME="$2"
        shift 2
        ;;
      --ipv4)
        IP_MODE="4"
        shift
        ;;
      --ipv6)
        IP_MODE="6"
        shift
        ;;
      --starttls)
        [[ $# -ge 2 ]] || die "--starttls requires a value"
        STARTTLS_MODE="$2"
        shift 2
        ;;
      --show-certificate)
        SHOW_CERT=1
        shift
        ;;
      --show-certificates)
        SHOW_CERTS=1
        shift
        ;;
      --show-client-cas)
        SHOW_CLIENT_CAS=1
        shift
        ;;
      --ocsp)
        OCSP=1
        shift
        ;;
      --sslscan-arg)
        [[ $# -ge 2 ]] || die "--sslscan-arg requires a value"
        SSL_ARGS+=("$2")
        shift 2
        ;;
      --sslscan-arg=*)
        SSL_ARGS+=("${1#*=}")
        shift
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      -q|--quiet)
        QUIET=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      --)
        shift
        while [[ $# -gt 0 ]]; do
          SSL_ARGS+=("$1")
          shift
        done
        ;;
      -*)
        die "Unknown option: $1"
        ;;
      *)
        TARGETS+=("$1")
        shift
        ;;
    esac
  done
}

load_targets_file() {
  local file_path="$1"
  [[ -f "$file_path" ]] || die "Targets file not found: $file_path"
  local line cleaned
  while IFS= read -r line || [[ -n "$line" ]]; do
    cleaned="${line%%#*}"
    cleaned="$(trim "$cleaned")"
    [[ -z "$cleaned" ]] && continue
    TARGETS+=("$cleaned")
  done < "$file_path"
}

validate_options() {
  [[ -n "$TARGETS_FILE" ]] && load_targets_file "$TARGETS_FILE"
  ((${#TARGETS[@]} > 0)) || die "No targets provided. Use --target, --targets-file, or positional targets."

  is_positive_int "$JOBS" || die "--jobs must be a positive integer"
  is_non_negative_int "$RETRIES" || die "--retries must be a non-negative integer"
  is_positive_int "$TIMEOUT" || die "--timeout must be a positive integer"
  is_positive_int "$CONNECT_TIMEOUT" || die "--connect-timeout must be a positive integer"

  if [[ -n "$SLEEP_MSEC" ]]; then
    is_non_negative_int "$SLEEP_MSEC" || die "--sleep must be a non-negative integer"
  fi

  if [[ -n "$STARTTLS_MODE" ]]; then
    case "$STARTTLS_MODE" in
      ftp|imap|irc|ldap|mysql|pop3|psql|smtp|xmpp|rdp|xmpp-server) ;;
      *) die "--starttls must be one of ftp,imap,irc,ldap,mysql,pop3,psql,smtp,xmpp,rdp,xmpp-server" ;;
    esac
  fi
}

require_tools() {
  if (( DRY_RUN == 0 )); then
    command -v sslscan >/dev/null 2>&1 || die "sslscan is not installed or not in PATH."
  fi
  command -v python3 >/dev/null 2>&1 || die "python3 is required to build summary reports."
}

setup_output_dirs() {
  if [[ -z "$OUTPUT_DIR" ]]; then
    OUTPUT_DIR="sslscan_advanced_$(date +%Y%m%d_%H%M%S)"
  fi

  TEXT_DIR="$OUTPUT_DIR/text"
  XML_DIR="$OUTPUT_DIR/xml"
  ERR_DIR="$OUTPUT_DIR/error"
  STATUS_DIR="$OUTPUT_DIR/status"
  CMD_DIR="$OUTPUT_DIR/commands"

  mkdir -p "$TEXT_DIR" "$XML_DIR" "$ERR_DIR" "$STATUS_DIR" "$CMD_DIR"
}

build_scan_command() {
  local target="$1"
  local xml_file="$2"
  local -n cmd_ref="$3"

  cmd_ref=(sslscan "--xml=$xml_file" "--no-colour" "--timeout=$TIMEOUT" "--connect-timeout=$CONNECT_TIMEOUT")

  [[ -n "$SLEEP_MSEC" ]] && cmd_ref+=("--sleep=$SLEEP_MSEC")
  [[ -n "$SNI_NAME" ]] && cmd_ref+=("--sni-name=$SNI_NAME")
  [[ "$IP_MODE" == "4" ]] && cmd_ref+=("--ipv4")
  [[ "$IP_MODE" == "6" ]] && cmd_ref+=("--ipv6")

  (( SHOW_CERT == 1 )) && cmd_ref+=("--show-certificate")
  (( SHOW_CERTS == 1 )) && cmd_ref+=("--show-certificates")
  (( SHOW_CLIENT_CAS == 1 )) && cmd_ref+=("--show-client-cas")
  (( OCSP == 1 )) && cmd_ref+=("--ocsp")

  if [[ -n "$STARTTLS_MODE" ]]; then
    case "$STARTTLS_MODE" in
      rdp) cmd_ref+=("--rdp") ;;
      xmpp-server) cmd_ref+=("--starttls-xmpp" "--xmpp-server") ;;
      *) cmd_ref+=("--starttls-$STARTTLS_MODE") ;;
    esac
  fi

  if ((${#SSL_ARGS[@]} > 0)); then
    cmd_ref+=("${SSL_ARGS[@]}")
  fi

  cmd_ref+=("$target")
}

scan_target() {
  local idx="$1"
  local total="$2"
  local target="$3"
  local safe prefix text_file xml_file err_file status_file cmd_file
  local max_attempts attempts_used attempt exit_code
  local -a cmd=()

  safe="$(safe_name "$target")"
  prefix="$(printf '%04d_%s' "$idx" "$safe")"
  text_file="$TEXT_DIR/$prefix.txt"
  xml_file="$XML_DIR/$prefix.xml"
  err_file="$ERR_DIR/$prefix.log"
  status_file="$STATUS_DIR/$prefix.status"
  cmd_file="$CMD_DIR/$prefix.cmd"

  build_scan_command "$target" "$xml_file" cmd

  printf '%q ' "${cmd[@]}" > "$cmd_file"
  printf '\n' >> "$cmd_file"

  max_attempts=$((RETRIES + 1))
  attempts_used=0
  exit_code=1

  for ((attempt=1; attempt<=max_attempts; attempt++)); do
    attempts_used="$attempt"

    if (( QUIET == 0 )); then
      printf '[%d/%d] %s (attempt %d/%d)\n' "$idx" "$total" "$target" "$attempt" "$max_attempts"
    fi

    if (( DRY_RUN == 1 )); then
      printf 'Dry run only. Command was not executed.\n' > "$text_file"
      : > "$xml_file"
      : > "$err_file"
      exit_code=0
      break
    fi

    "${cmd[@]}" > "$text_file" 2> "$err_file"
    exit_code=$?

    if (( exit_code == 0 )); then
      break
    fi

    if (( attempt < max_attempts )); then
      sleep "$attempt"
    fi
  done

  {
    printf 'target=%s\n' "$target"
    printf 'index=%d\n' "$idx"
    printf 'exit_code=%d\n' "$exit_code"
    printf 'attempts=%d\n' "$attempts_used"
    printf 'text=%s\n' "$text_file"
    printf 'xml=%s\n' "$xml_file"
    printf 'error=%s\n' "$err_file"
    printf 'command=%s\n' "$cmd_file"
  } > "$status_file"

  if (( QUIET == 0 )); then
    if (( exit_code == 0 )); then
      printf '    -> completed: %s\n' "$target"
    else
      printf '    -> failed (exit %d): %s\n' "$exit_code" "$target"
    fi
  fi
}

run_scans() {
  local total="${#TARGETS[@]}"
  local idx running
  running=0

  for idx in "${!TARGETS[@]}"; do
    scan_target "$((idx + 1))" "$total" "${TARGETS[$idx]}" &
    ((running += 1))
    if (( running >= JOBS )); then
      wait -n
      ((running -= 1))
    fi
  done

  while (( running > 0 )); do
    wait -n
    ((running -= 1))
  done
}

generate_summary() {
  local summary_csv summary_md
  summary_csv="$OUTPUT_DIR/summary.csv"
  summary_md="$OUTPUT_DIR/summary.md"

  python3 - "$STATUS_DIR" "$summary_csv" "$summary_md" <<'PY'
import csv
import datetime
import pathlib
import sys
import xml.etree.ElementTree as ET

status_dir = pathlib.Path(sys.argv[1])
summary_csv = pathlib.Path(sys.argv[2])
summary_md = pathlib.Path(sys.argv[3])


def parse_status_file(path: pathlib.Path) -> dict:
    data = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            data[key.strip()] = value.strip()
    return data


def is_true(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on", "enabled", "supported"}


def strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def normalize_protocol(proto_type: str, version: str) -> str:
    t = (proto_type or "").strip().lower()
    v = (version or "").strip().lower()

    if t == "ssl":
        if v in {"2", "2.0"}:
            return "SSLv2"
        if v in {"3", "3.0"}:
            return "SSLv3"
        return f"SSLv{version}"
    if t == "tls":
        if v in {"1", "1.0"}:
            return "TLSv1.0"
        if v in {"1.1"}:
            return "TLSv1.1"
        if v in {"1.2"}:
            return "TLSv1.2"
        if v in {"1.3"}:
            return "TLSv1.3"
        return f"TLSv{version}"
    return f"{proto_type}{version}"


def parse_sslscan_xml(xml_path: pathlib.Path) -> dict:
    result = {
        "insecure_protocols": set(),
        "weak_ciphers": set(),
        "heartbleed": False,
        "compression": False,
        "insecure_renegotiation": False,
        "weak_cert_signature": False,
        "parse_error": "",
    }

    if not xml_path.exists() or xml_path.stat().st_size == 0:
        result["parse_error"] = "XML output missing or empty."
        return result

    try:
        root = ET.parse(xml_path).getroot()
    except Exception as exc:  # noqa: BLE001
        result["parse_error"] = f"XML parse error: {exc}"
        return result

    tests = [node for node in root.iter() if strip_ns(node.tag) == "ssltest"]
    if not tests and strip_ns(root.tag) == "ssltest":
        tests = [root]
    if not tests:
        result["parse_error"] = "No ssltest node found in XML."
        return result

    weak_keywords = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")
    insecure_versions = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}

    for test in tests:
        for node in test.iter():
            tag = strip_ns(node.tag)

            if tag == "protocol":
                enabled = node.attrib.get("enabled", "")
                if is_true(enabled):
                    protocol = normalize_protocol(
                        node.attrib.get("type", ""),
                        node.attrib.get("version", ""),
                    )
                    if protocol in insecure_versions:
                        result["insecure_protocols"].add(protocol)

            elif tag == "cipher":
                status = (node.attrib.get("status", "") or "").strip().lower()
                if status and status not in {"accepted", "preferred", "enabled"}:
                    continue

                cipher_name = (node.attrib.get("cipher") or node.attrib.get("name") or "").upper()
                bits_raw = node.attrib.get("bits") or "0"
                try:
                    bits = int(bits_raw)
                except ValueError:
                    bits = 0

                weak = False
                if bits and bits < 128:
                    weak = True
                if cipher_name and any(keyword in cipher_name for keyword in weak_keywords):
                    weak = True
                if weak and cipher_name:
                    result["weak_ciphers"].add(cipher_name)

            elif tag == "heartbleed":
                if is_true(node.attrib.get("vulnerable", "")):
                    result["heartbleed"] = True

            elif tag == "compression":
                if is_true(node.attrib.get("supported", "")):
                    result["compression"] = True

            elif tag == "renegotiation":
                supported = is_true(node.attrib.get("supported", "1"))
                secure = is_true(node.attrib.get("secure", "1"))
                if supported and not secure:
                    result["insecure_renegotiation"] = True

            elif tag == "signature-algorithm":
                signature = (node.text or "").strip().lower()
                if "sha1" in signature or "md5" in signature:
                    result["weak_cert_signature"] = True

    return result


def severity_and_notes(scan_ok: bool, parsed: dict) -> tuple[str, str]:
    if not scan_ok:
        return "ERROR", "sslscan command failed."

    score = 0
    notes = []

    if parsed["parse_error"]:
        score = max(score, 20)
        notes.append(parsed["parse_error"])
    if parsed["heartbleed"]:
        score = max(score, 100)
        notes.append("Heartbleed vulnerability reported.")
    if parsed["insecure_protocols"]:
        score = max(score, 90)
        notes.append("Legacy protocols enabled: " + ",".join(sorted(parsed["insecure_protocols"])))
    if parsed["weak_ciphers"]:
        score = max(score, 80)
        notes.append(f"Weak ciphers accepted: {len(parsed['weak_ciphers'])}")
    if parsed["weak_cert_signature"]:
        score = max(score, 70)
        notes.append("Weak certificate signature algorithm detected.")
    if parsed["insecure_renegotiation"]:
        score = max(score, 60)
        notes.append("Insecure renegotiation supported.")
    if parsed["compression"]:
        score = max(score, 50)
        notes.append("Compression enabled (possible CRIME risk).")

    if score >= 90:
        severity = "HIGH"
    elif score >= 60:
        severity = "MEDIUM"
    elif score >= 40:
        severity = "LOW"
    else:
        severity = "OK"

    return severity, "; ".join(notes) if notes else "No obvious weak settings detected."


rows = []
for status_file in sorted(status_dir.glob("*.status")):
    data = parse_status_file(status_file)
    exit_code = int(data.get("exit_code", "1"))
    xml_path = pathlib.Path(data.get("xml", ""))
    parsed = parse_sslscan_xml(xml_path) if exit_code == 0 else {
        "insecure_protocols": set(),
        "weak_ciphers": set(),
        "heartbleed": False,
        "compression": False,
        "insecure_renegotiation": False,
        "weak_cert_signature": False,
        "parse_error": "",
    }

    severity, notes = severity_and_notes(exit_code == 0, parsed)
    rows.append(
        {
            "target": data.get("target", ""),
            "exit_code": exit_code,
            "severity": severity,
            "legacy_protocols": ",".join(sorted(parsed["insecure_protocols"])),
            "weak_cipher_count": len(parsed["weak_ciphers"]),
            "heartbleed": "YES" if parsed["heartbleed"] else "NO",
            "compression": "YES" if parsed["compression"] else "NO",
            "insecure_renegotiation": "YES" if parsed["insecure_renegotiation"] else "NO",
            "weak_cert_signature": "YES" if parsed["weak_cert_signature"] else "NO",
            "notes": notes,
            "text_report": data.get("text", ""),
            "xml_report": data.get("xml", ""),
            "error_log": data.get("error", ""),
            "command_file": data.get("command", ""),
        }
    )

severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "OK": 3, "ERROR": 4}
rows.sort(key=lambda row: (severity_order.get(row["severity"], 99), row["target"]))

summary_csv.parent.mkdir(parents=True, exist_ok=True)
with summary_csv.open("w", newline="", encoding="utf-8") as fh:
    writer = csv.DictWriter(
        fh,
        fieldnames=[
            "target",
            "exit_code",
            "severity",
            "legacy_protocols",
            "weak_cipher_count",
            "heartbleed",
            "compression",
            "insecure_renegotiation",
            "weak_cert_signature",
            "notes",
            "text_report",
            "xml_report",
            "error_log",
            "command_file",
        ],
    )
    writer.writeheader()
    writer.writerows(rows)

total = len(rows)
counts = {key: 0 for key in ("HIGH", "MEDIUM", "LOW", "OK", "ERROR")}
for row in rows:
    counts[row["severity"]] = counts.get(row["severity"], 0) + 1

with summary_md.open("w", encoding="utf-8") as fh:
    fh.write("# Advanced SSLScan Report\n\n")
    fh.write(f"- Generated (UTC): {datetime.datetime.now(datetime.timezone.utc).isoformat()}\n")
    fh.write(f"- Total targets: {total}\n")
    fh.write(
        f"- Severity counts: HIGH={counts.get('HIGH', 0)}, MEDIUM={counts.get('MEDIUM', 0)}, "
        f"LOW={counts.get('LOW', 0)}, OK={counts.get('OK', 0)}, ERROR={counts.get('ERROR', 0)}\n\n"
    )
    fh.write(
        "| Target | Exit | Severity | Legacy Protocols | Weak Ciphers | Heartbleed | "
        "Compression | Insecure Renegotiation | Weak Cert Sig |\n"
    )
    fh.write("|---|---:|---|---|---:|---|---|---|---|\n")
    for row in rows:
        fh.write(
            f"| {row['target']} | {row['exit_code']} | {row['severity']} | "
            f"{row['legacy_protocols'] or '-'} | {row['weak_cipher_count']} | "
            f"{row['heartbleed']} | {row['compression']} | "
            f"{row['insecure_renegotiation']} | {row['weak_cert_signature']} |\n"
        )

print(f"SUMMARY_TOTAL={total}")
print(f"SUMMARY_HIGH={counts.get('HIGH', 0)}")
print(f"SUMMARY_MEDIUM={counts.get('MEDIUM', 0)}")
print(f"SUMMARY_LOW={counts.get('LOW', 0)}")
print(f"SUMMARY_OK={counts.get('OK', 0)}")
print(f"SUMMARY_ERROR={counts.get('ERROR', 0)}")
print(f"SUMMARY_CSV={summary_csv}")
print(f"SUMMARY_MD={summary_md}")
PY
}

on_interrupt() {
  printf '\n[!] Interrupted. Terminating active scans...\n' >&2
  jobs -pr | xargs -r kill
  exit 130
}

main() {
  trap on_interrupt INT TERM

  parse_args "$@"
  validate_options
  require_tools
  setup_output_dirs

  if (( QUIET == 0 )); then
    printf '[+] Version: %s\n' "$VERSION"
    printf '[+] Targets: %d\n' "${#TARGETS[@]}"
    printf '[+] Parallel jobs: %d\n' "$JOBS"
    printf '[+] Output dir: %s\n' "$OUTPUT_DIR"
    if (( DRY_RUN == 1 )); then
      printf '[+] Dry run mode enabled. No network scans will execute.\n'
    fi
  fi

  run_scans
  local summary_out
  summary_out="$(generate_summary)"

  printf '\n[+] Scan complete.\n'
  printf '[+] Artifacts:\n'
  printf '    - Text reports: %s\n' "$TEXT_DIR"
  printf '    - XML reports:  %s\n' "$XML_DIR"
  printf '    - Error logs:   %s\n' "$ERR_DIR"
  printf '    - Status files: %s\n' "$STATUS_DIR"
  printf '    - Commands:     %s\n' "$CMD_DIR"
  printf '%s\n' "$summary_out"
}

main "$@"
