#!/usr/bin/env bash
# Render review stills: tools/stills.sh <CompositionId> frame [frame...]
set -e
comp=$1; shift
for fr in "$@"; do
  npx remotion still src/index.ts "$comp" "out/stills/${comp}-$(printf %04d $fr).png" --frame="$fr" --props='{"audio":"none","captions":false,"ctaUrl":""}' --log=error &
  while [ "$(jobs -r | wc -l)" -ge 3 ]; do sleep 0.3; done
done
wait
