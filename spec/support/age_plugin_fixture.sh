#!/bin/sh
# Independent age-plugin fixture.
#
# The reply transcripts below are literal wire bytes, not produced by
# Age::Plugin::Framing, so a bug shared by the module's encoder and decoder
# cannot pass the interop test. The framing is the age header stanza format:
# "-> <type> <args...>\n", unpadded base64 body lines of at most 64 columns,
# then a line shorter than 64 columns (empty for these short bodies).
#
# Usage: sh age_plugin_fixture.sh [capture-path] --age-plugin=recipient-v1|identity-v1
# The optional capture path receives everything the client writes on stdin.

capture=""
mode=""
for arg in "$@"; do
  case "$arg" in
    --age-plugin=recipient-v1) mode="recipient" ;;
    --age-plugin=identity-v1) mode="identity" ;;
    *) capture="$arg" ;;
  esac
done

case "$mode" in
  recipient)
    cat <<'RESPONSE'
-> recipient-stanza 0 X25519 abc
AAECAwQFBgcICQoLDA0ODw
-> done

RESPONSE
    ;;
  identity)
    cat <<'RESPONSE'
-> file-key 0
AAECAwQFBgcICQoLDA0ODw
-> done

RESPONSE
    ;;
  *)
    echo "unsupported age plugin mode" >&2
    exit 2
    ;;
esac

if [ -n "$capture" ]; then
  cat > "$capture"
fi
