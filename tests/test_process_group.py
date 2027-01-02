"""mara.process_group: a child run in a process group of its own is stopped with its group when the parent running it is
sent SIGTERM or SIGINT. The parent is a driver program the test starts, since pytest's own process takes no
signal a test sends; run where there is /proc (needs_proc), which a child's end is read from."""

from __future__ import annotations

import signal
import time

import pytest

from tests.child_signals import CHILD, ended, left_nothing_running, needs_proc, start_driver, wait_gone

pytestmark = needs_proc

# The parent: runs the child through run_child, as the scripts run theirs.
DRIVER = """
import sys
from mara.process_group import run_child
run_child([sys.executable, "-c", sys.argv[1], sys.argv[2], "a", "b", "c", "d"], capture_output=True, text=True)
"""


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_a_signal_to_the_parent_stops_the_child_and_its_group(tmp_path, sig):
    driver, (child, grandchild) = start_driver(tmp_path, DRIVER, CHILD)
    with left_nothing_running(driver, child, grandchild):
        started = time.monotonic()
        driver.send_signal(sig)
        has_ended = ended(driver)
        assert wait_gone([child, grandchild]) == [], "the child or its grandchild outlived the parent"
        err = driver.stderr.read()
        assert has_ended and driver.returncode != 0
        assert signal.Signals(sig).name in err, err
        assert " -c <code> " in err and " a b c ..." in err and " d " not in err, err  # seven parts, the -c program hidden
        assert time.monotonic() - started < 5, "the child was killed after the grace, not stopped by SIGTERM at once"


# A child that ignores SIGTERM (its grandchild too), writes both pids, then runs until killed.
IGNORING = """
import signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
grandchild = subprocess.Popen([sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)"])
open(sys.argv[1], "w").write(f"{__import__('os').getpid()} {grandchild.pid}")
time.sleep(120)
"""

GRACE_DRIVER = """
import sys
from mara.process_group import run_child
run_child([sys.executable, "-c", sys.argv[1], sys.argv[2]], grace=0.5)
"""


def test_a_child_that_ignores_sigterm_is_killed_with_its_group_after_the_grace(tmp_path):
    driver, (child, grandchild) = start_driver(tmp_path, GRACE_DRIVER, IGNORING)
    with left_nothing_running(driver, child, grandchild):
        time.sleep(0.3)  # the grandchild has installed its SIG_IGN by now
        started = time.monotonic()
        driver.send_signal(signal.SIGTERM)
        ended(driver)  # not communicate: a grandchild left running would hold the driver's pipes open
        assert wait_gone([child, grandchild]) == [], "a SIGTERM-ignoring child or grandchild outlived the kill"
        assert time.monotonic() - started >= 0.5, "it was killed before its grace"
        assert time.monotonic() - started < 5, "it was killed long after its grace, not when the grace passed"


# The parent is sent the signal while subprocess.Popen still waits for the child to exec: the child, after the fork,
# writes its pid and sleeps in preexec_fn before it runs the program.
PRESTART_DRIVER = """
import os, sys, time
from mara.process_group import run_child
pids = sys.argv[2]


def slow_exec():
    open(pids, "w").write(f"{os.getpid()} {os.getpid()}")
    time.sleep(1)


run_child([sys.executable, "-c", "import time; time.sleep(120)"], preexec_fn=slow_exec)
"""


def test_a_signal_that_comes_before_the_child_exists_stops_it_once_it_does(tmp_path):
    driver, (child, _) = start_driver(tmp_path, PRESTART_DRIVER, "unused")
    with left_nothing_running(driver, child):
        started = time.monotonic()
        driver.send_signal(signal.SIGTERM)
        ended(driver)
        assert wait_gone([child]) == [], "a child signalled before it existed outlived the parent"
        assert time.monotonic() - started < 5, "the child was killed after the grace, not stopped by SIGTERM once it existed"
        assert driver.returncode != 0 and "SIGTERM" in driver.stderr.read()


# The wait fails once the child runs, as an error reading its pipes would.
FAILING_DRIVER = """
import os, subprocess, sys, time
from mara.process_group import run_child


def broken(self, *a, **k):
    while not (os.path.exists(sys.argv[2]) and open(sys.argv[2]).read().strip()):
        time.sleep(0.05)
    raise OSError("the pipes broke")


subprocess.Popen.communicate = broken
run_child([sys.executable, "-c", sys.argv[1], sys.argv[2]], grace=1)
"""


def test_any_other_exception_out_of_the_wait_stops_the_child_and_its_group_then_propagates(tmp_path):
    driver, (child, grandchild) = start_driver(tmp_path, FAILING_DRIVER, CHILD)
    with left_nothing_running(driver, child, grandchild):
        ended(driver)
        assert wait_gone([child, grandchild]) == [], "the child or its grandchild outlived the failed wait"
        assert driver.returncode != 0 and "OSError: the pipes broke" in driver.stderr.read()


# A child that honours SIGTERM but leaves a grandchild that ignores it, its output not captured: the child ends at once,
# and what of its group outlived it is killed after the grace.
LEAVES_ONE = """
import subprocess, sys, time
grandchild = subprocess.Popen([sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)"])
open(sys.argv[1], "w").write(f"{__import__('os').getpid()} {grandchild.pid}")
time.sleep(120)
"""


def test_what_of_the_group_outlives_the_child_is_killed_after_the_grace(tmp_path):
    driver, (child, grandchild) = start_driver(tmp_path, GRACE_DRIVER, LEAVES_ONE)
    with left_nothing_running(driver, child, grandchild):
        time.sleep(0.3)  # the grandchild has installed its SIG_IGN by now
        driver.send_signal(signal.SIGTERM)
        ended(driver)
        assert wait_gone([child, grandchild]) == [], "the grandchild that ignores SIGTERM outlived its group's child"


# The parent ignored SIGINT before run_child was called, as a job a shell put in the background does.
IGNORED_DRIVER = """
import signal, sys
from mara.process_group import run_child
signal.signal(signal.SIGINT, signal.SIG_IGN)
run_child([sys.executable, "-c", "import os, sys, time; open(sys.argv[1], 'w').write(f'{os.getpid()} {os.getpid()}'); time.sleep(1)",
           sys.argv[2]])
print("ran to its end")
"""


def test_a_signal_the_parent_ignored_stays_ignored(tmp_path):
    driver, (child, _) = start_driver(tmp_path, IGNORED_DRIVER, "unused")
    with left_nothing_running(driver, child):
        driver.send_signal(signal.SIGINT)
        assert ended(driver), "the parent did not end"
        assert driver.returncode == 0 and "ran to its end" in driver.stdout.read()


# A child that starts a process which leaves the group (a session of its own) and holds the child's pipes.
ESCAPES = """
import subprocess, sys, time
escaped = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"], start_new_session=True)
open(sys.argv[1], "w").write(f"{__import__('os').getpid()} {escaped.pid}")
time.sleep(120)
"""

PIPED_GRACE_DRIVER = """
import sys
from mara.process_group import run_child
run_child([sys.executable, "-c", sys.argv[1], sys.argv[2]], capture_output=True, grace=0.5)
"""


def test_a_process_that_left_the_group_and_holds_its_pipes_cannot_keep_the_parent_waiting(tmp_path):
    driver, (child, escaped) = start_driver(tmp_path, PIPED_GRACE_DRIVER, ESCAPES)
    with left_nothing_running(driver, child, escaped):
        driver.send_signal(signal.SIGTERM)
        assert ended(driver), "the parent kept reading pipes a process outside the group held"
        assert wait_gone([child]) == [] and driver.returncode != 0


def test_a_timeout_stops_the_child_instead_of_waiting_for_it():
    import subprocess
    import sys

    from mara.process_group import run_child

    with pytest.raises(subprocess.TimeoutExpired):
        run_child([sys.executable, "-c", "import time; time.sleep(4)"], timeout=0.1)
