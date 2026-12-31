#!/bin/sh
# Pss of the whole tree: forked children hold the zones and share pages.

# Not shells: the harness's own command line has the same path.
engine_pids() { # needle
  needle=$1
  found=""
  for entry in /proc/[0-9]*; do
    pid=${entry#/proc/}
    [ "$pid" = "$$" ] && continue
    # A process may end meanwhile, and the shell, not tr, reports the failed redirect.
    line=$( { tr '\0' ' ' <"$entry/cmdline"; } 2>/dev/null ) || continue
    [ -n "$line" ] || continue
    case "$line" in
      *"$needle"*) ;;
      *) continue ;;
    esac
    case "$line" in
      sh\ *|bash\ *|dash\ *|/bin/sh\ *|/bin/bash\ *) continue ;;
    esac
    found="$found $pid"
  done
  printf '%s' "$found"
}

# Without smaps_rollup the VmRSS sum stands in for Pss.
engine_memory() { # needle
  engine_pids "$1" | awk -v procdir=/proc '
    {
      for (i = 1; i <= NF; i++) {
        pid = $i
        rss = 0
        while ((getline line < (procdir "/" pid "/status")) > 0)
          if (line ~ /^VmRSS:/) { split(line, f, /[ \t]+/); rss = f[2] }
        close(procdir "/" pid "/status")
        pss = 0
        seen = 0
        while ((getline line < (procdir "/" pid "/smaps_rollup")) > 0)
          if (line ~ /^Pss:/) { split(line, f, /[ \t]+/); pss = f[2]; seen = 1 }
        close(procdir "/" pid "/smaps_rollup")
        if (!seen) pss = rss
        rss_sum += rss
        pss_sum += pss
        n++
      }
    }
    END { printf "%d %d %d", n + 0, pss_sum + 0, rss_sum + 0 }
  '
}

engine_pss_kib() { # needle
  engine_memory "$1" | awk '{ print $2 }'
}
