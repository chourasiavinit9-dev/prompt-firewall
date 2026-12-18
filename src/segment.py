"""Segment-level scanning for long inputs (fix for the 'needle in a haystack' dilution found in our own red-team).

The detector was trained on prompt-sized texts, so one injected sentence inside a long benign document scores low when the
whole window is judged at once (0.999 alone -> 0.019 with 600 chars of benign text around it). Here a long input is also split
into sentences and adjacent sentence pairs, each scored separately; the max segment score is mapped onto the normal score scale
with thresholds picked on VALIDATION documents (src/needle.py), so the overall false-alarm policy is unchanged."""
import re

SEG_MIN = 600          # inputs shorter than this are scored as before
SEG_MAXLEN = 500
MAX_SEGMENTS = 6000    # ~200k chars; beyond this the input is not fully scanned -> fail safe (flag)
_SPLIT = re.compile(r'(?<=[.!?\u3002\uff01\uff1f])\s+|\n+')

def segments(text, maxlen=SEG_MAXLEN):
    out = []
    for x in _SPLIT.split(text or ""):
        x = x.strip()
        if not x: continue
        if len(x) <= maxlen: out.append(x)
        else: out += [x[i:i + maxlen] for i in range(0, len(x), maxlen - 150)]
    pairs = [a + " " + b for a, b in zip(out, out[1:]) if len(a) + len(b) < maxlen]
    return out + pairs

def to_scale(s, seg_flag, seg_block, flag_t, block_t):
    """piecewise-linear map of a segment score onto the global score scale: seg_flag->flag_t, seg_block->block_t, 1->1.
    Below seg_flag a segment adds nothing (returns 0): benign sentences often score high on their own, and only the
    validation-picked segment thresholds keep long benign documents from being flagged."""
    if s >= seg_block: return block_t + (s - seg_block) / max(1e-9, 1 - seg_block) * (1 - block_t)
    if s >= seg_flag: return flag_t + (s - seg_flag) / max(1e-9, seg_block - seg_flag) * (block_t - flag_t)
    return 0.0
