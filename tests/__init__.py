import os

# The self-tests raise pretend alarms. Keep them silent so they never pop up real
# alerts or notifications on the person's Mac while the installer runs the tests.
os.environ["SEATBELT_QUIET"] = "1"

