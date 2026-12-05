from collections import Counter
from statistics import mean, median
from datetime import datetime
import math

ARTEX = 'llm_agent'

def features(events):
    times = sorted(datetime.fromisoformat(e["time"].replace("Z", "+00:00")) for e in events)
    gaps = [(b-a).total_seconds() for a, b in zip(times, times[1:])]
    return (len(events), len({e["path"] for e in events}) / len(events),
            mean(int(e["status"]) >= 400 for e in events), median(gaps) if gaps else None)


def predict(x, references, variant):
    if variant == "majority":
        counts = Counter(label for _, label in references)
        labels = {k for k, v in counts.items() if v == max(counts.values())}
    else:
        size = 4 if variant == "with_time" else 3
        distances = []
        for ref, label in references:
            d = mean(abs(a-b)/max(a,b) if max(a,b) else 0
                     for a,b in zip(x[:size], ref[:size]) if a is not None and b is not None)
            distances.append((d, label))
        best = min(d for d, _ in distances)
        labels = {label for d, label in distances if math.isclose(d, best, abs_tol=1e-12)}
    return labels.pop() if len(labels) == 1 else "unknown"


def predict_compatible(vector,references):
    pool=[(x,label) for x,label in references if (x[-1] is None)==(vector[-1] is None)]
    return predict(vector,pool,"with_time") if pool else "unknown"


def early(observed_trace, c_label, available):
    """Only the observed prefix, C's fixed results and held-out reference prefixes."""
    if len(observed_trace)!=2:
        return "defer","second_not_observed"
    matched={label for label,ref_trace in available if ref_trace==observed_trace}
    if ARTEX not in matched:
        return "defer","no_art_ex_matching_trace"
    if not matched- {ARTEX}:
        return "defer","no_non_llm_matching_trace"
    if c_label!=ARTEX:
        return "defer","no_art_ex_label_from_c"
    return ARTEX,"matched_two_origin_trace_and_c_art_ex"
