"""Use isolated processes and the real batch checkpoint path. No live service, credentials or charges."""
import sys

import pytest

from scripts import scale_review as scale


@pytest.mark.skipif(sys.platform != "linux", reason="Linux ru_maxrss")
def test_service_recovery():
    result = scale.run(25, 1, True)
    normal, outage, resumed = (result[key] for key in ("normal", "outage", "resumed"))
    assert normal["files"] == 25 and normal["batches"] == 3 and normal["votes"] > 0
    assert result["actual_usd"] is None and result["mode"] == "mock"
    assert normal["digest"] == resumed["digest"]
    assert outage["failed"] == 11 and result["extra_vs_uninterrupted"] == 33
    assert result["saved_vs_restart"] == resumed["restored"] == 36
    assert result["total_with_outage"] == normal["requests"] + 33
    assert all(r["peak_rss_kib"] > 0 for r in (normal, outage, resumed))
    with pytest.raises(ValueError, match="accounting"):
        scale.reconcile(normal, outage, {**resumed, "restored": 1}, 25)
    with pytest.raises(ValueError, match="divergent"):
        scale.reconcile(normal, outage, {**resumed, "digest": "stale"}, 25)
    with pytest.raises(ValueError, match="isolated"):
        scale.reconcile(normal, {**outage, "failed": 0}, resumed, 25)
