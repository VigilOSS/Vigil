#!/usr/bin/env bash

scope_entries() {
    local eng_dir="${1:?engagement dir required}"
    jq -r '
        [
          .hostname,
          (.hosts // []),
          (.scope_hosts // []),
          (.scope // [])
        ]
        | flatten
        | map(select(type == "string" and . != ""))
        | unique[]
    ' \
        "$eng_dir/scope.json" 2>/dev/null || true
}

out_of_scope_entries() {
    local eng_dir="${1:?engagement dir required}"
    jq -r '
        (.out_of_scope // [])
        | map(select(type == "string" and . != ""))
        | unique[]
    ' \
        "$eng_dir/scope.json" 2>/dev/null || true
}

extract_command_hosts() {
    local command="${1:-}"

    {
        printf '%s\n' "$command" | grep -oE '(https?://)?[a-zA-Z0-9]([a-zA-Z0-9-]*\.)+[a-zA-Z]{2,}(:[0-9]+)?' 2>/dev/null \
            | sed -E 's|^https?://||' | sed -E 's|:[0-9]+$||'
        printf '%s\n' "$command" | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' 2>/dev/null
    } | sort -u
}

# Scope entries read as vigil_cli.scope_entries reads them; the parity table in
# agent/scripts/assess/tests/test_scope_matcher_parity.py pins this copy.
_SCOPE_LDH='[a-z0-9]([a-z0-9-]*[a-z0-9])?'
_SCOPE_NAME="^${_SCOPE_LDH}(\.${_SCOPE_LDH})+$"
_SCOPE_HOST="^${_SCOPE_LDH}(\.${_SCOPE_LDH})*$"
_SCOPE_MATCH_LABEL='[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?'
_SCOPE_MATCH_HOST="^${_SCOPE_MATCH_LABEL}(\.${_SCOPE_MATCH_LABEL})*$"
_SCOPE_IPV4='^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'

_scope_is_ipv4() {
    local octet
    [[ "$1" =~ $_SCOPE_IPV4 ]] || return 1
    for octet in ${1//./ }; do
        [[ "$((10#$octet))" -le 255 ]] || return 1
    done
}

# _scope_is_name NAME MIN_LABELS: a DNS name of LDH labels that is not a
# dotted quad (an IPv4 address reads as an address, never as a name).
_scope_is_name() {
    local name="$1"
    if [[ "${2:-1}" -gt 1 ]]; then
        [[ "$name" =~ $_SCOPE_NAME ]] || return 1
    else
        [[ "$name" =~ $_SCOPE_HOST ]] || return 1
    fi
    [[ ! "$name" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
}

# _scope_pattern_ok PATTERN: a `*` pattern whose last `*` is followed by a
# literal suffix of two or more labels, the last one not numeric.
_scope_pattern_ok() {
    local pattern="$1" tail suffix prefix label
    [[ "$pattern" =~ ^[a-z0-9.*-]+$ ]] || return 1
    tail="${pattern##*\*}"
    [[ "$tail" == *.* ]] || return 1
    suffix="${tail#*.}"
    _scope_is_name "$suffix" 2 || return 1
    [[ ! "${suffix##*.}" =~ ^[0-9]+$ ]] || return 1
    prefix="${pattern%"$suffix"}"
    prefix="${prefix%.}"
    [[ "$prefix" != .* && "$prefix" != *..* ]] || return 1
    local -a labels=()
    IFS=. read -r -a labels <<< "$prefix"
    for label in "${labels[@]}"; do
        [[ "$label" == *\** || "$label" =~ ^${_SCOPE_LDH}$ ]] || return 1
    done
}

# scope_entry_host ENTRY: print the host-matchable form of one scope.json entry
# (a host or IP, `*.suffix`, or a `*` pattern), or fail when no scope shape
# accepts it. A CIDR admits no host name, so it fails here too.
scope_entry_host() {
    local entry rest port
    entry="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')"
    [[ -n "$entry" && "$entry" != *[[:space:]]* ]] || return 1
    while [[ "$entry" == *'**'* ]]; do entry="${entry//\*\*/*}"; done
    if [[ "$entry" == *'*'* ]]; then
        [[ "$entry" != */* && "$entry" != *:* ]] || return 1
        entry="${entry%.}"
        if [[ "$entry" == '*.'* && "${entry#\*.}" != *'*'* ]]; then
            _scope_is_name "${entry#\*.}" 2 || return 1
        else
            _scope_pattern_ok "$entry" || return 1
        fi
        printf '%s\n' "$entry"
        return 0
    fi
    if [[ "$entry" == *://* ]]; then
        case "$entry" in http://*|https://*) ;; *) return 1 ;; esac
        rest="${entry#*://}"
        rest="${rest%%[/?#]*}"
    elif [[ "$entry" == */* || "$entry" == *[?#]* ]]; then
        return 1
    else
        rest="$entry"
    fi
    [[ -n "$rest" && "$rest" != *@* ]] || return 1
    if [[ "$rest" == \[* ]]; then
        port="${rest#*]}"
        rest="${rest#\[}"
        rest="${rest%%]*}"
        [[ -z "$port" || "$port" =~ ^:[0-9]+$ ]] || return 1
        [[ "$rest" == *:* && "$rest" =~ ^[0-9a-f:.]+$ ]] || return 1
    elif [[ "$rest" == *:*:* ]]; then
        [[ "$entry" != *://* && "$rest" =~ ^[0-9a-f:.]+$ ]] || return 1
    elif [[ "$rest" == *:* ]]; then
        [[ "${rest##*:}" =~ ^[0-9]+$ ]] || return 1
        rest="${rest%:*}"
    fi
    rest="${rest%.}"
    if [[ "$rest" != *:* ]] && ! _scope_is_ipv4 "$rest" && ! _scope_is_name "$rest" 1; then
        return 1
    fi
    printf '%s\n' "$rest"
}

host_in_scope() {
    local host="${1:?host required}"
    case "$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')" in
        localhost|127.0.0.1|0.0.0.0|::1) return 0 ;;
    esac
    host_matches_scope_entries "$@"
}

# host_matches_scope_entries HOST ENTRY...: whether any entry covers HOST, as
# vigil_cli.scope_entries matches it (a host may carry `_` in a label).
host_matches_scope_entries() {
    local host="${1:?host required}"
    shift
    local raw allowed wildcard_domain
    host="$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')"
    host="${host%.}"
    [[ "$host" == *:* || "$host" =~ $_SCOPE_MATCH_HOST ]] || return 1

    for raw in "$@"; do
        allowed="$(scope_entry_host "$raw")" || continue
        if [[ "$host" == "$allowed" ]]; then
            return 0
        fi
        wildcard_domain="${allowed#\*.}"
        if [[ "$allowed" == '*.'* && "$wildcard_domain" != *'*'* ]]; then
            case "$host" in
                *".$wildcard_domain"|"$wildcard_domain") return 0 ;;
            esac
        elif [[ "$allowed" == *'*'* ]] && ! _scope_is_ipv4 "$host"; then
            # A pattern: each `*` matches any run of host characters, dots
            # included; the host is validated above, so the glob is that match.
            # shellcheck disable=SC2053
            [[ "$host" == $allowed ]] && return 0
        fi
    done

    return 1
}

command_uses_raw_curl() {
    local command="${1:-}"

    # Every match contains the literal word, so most commands need no grep.
    case "$command" in
        *curl*) ;;
        *) return 1 ;;
    esac
    printf '%s\n' "$command" | grep -Eq '(^|[[:space:];|&(])(/usr/bin/curl|curl)([[:space:]]|$)'
}

command_hits_in_scope_target_with_raw_curl() {
    local eng_dir="${1:?engagement dir required}"
    local command="${2:-}"

    command_uses_raw_curl "$command" || return 1

    local -a scope_list=()
    while IFS= read -r item; do
        [[ -n "$item" ]] && scope_list+=("$item")
    done < <(scope_entries "$eng_dir")

    [[ "${#scope_list[@]}" -gt 0 ]] || return 1

    # Carve-outs deny everywhere: a host an out_of_scope entry covers is not
    # an in-scope target (a CIDR carve-out names no host and is not applied).
    local -a deny_list=()
    while IFS= read -r item; do
        [[ -n "$item" ]] && deny_list+=("$item")
    done < <(out_of_scope_entries "$eng_dir")

    local host
    while IFS= read -r host; do
        [[ -n "$host" ]] || continue
        if host_in_scope "$host" "${scope_list[@]}" \
                && { [[ "${#deny_list[@]}" -eq 0 ]] || ! host_matches_scope_entries "$host" "${deny_list[@]}"; }; then
            return 0
        fi
    done < <(extract_command_hosts "$command")

    return 1
}

command_hits_out_of_scope_host_with_raw_curl() {
    local eng_dir="${1:?engagement dir required}"
    local command="${2:-}"

    command_uses_raw_curl "$command" || return 1

    local -a deny_list=()
    while IFS= read -r item; do
        [[ -n "$item" ]] && deny_list+=("$item")
    done < <(out_of_scope_entries "$eng_dir")

    [[ "${#deny_list[@]}" -gt 0 ]] || return 1

    local host
    while IFS= read -r host; do
        [[ -n "$host" ]] || continue
        if host_matches_scope_entries "$host" "${deny_list[@]}"; then
            return 0
        fi
    done < <(extract_command_hosts "$command")

    return 1
}
