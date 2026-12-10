"""Response: what to do once S3 Sentinel raises an alert. Blocking the attacker (playbook), carrying the blocks out and undoing them
(execute), and putting damaged files back (restore). Separate from sentinel_core on purpose: the detection code and the models stay
exactly as they were tested; this package only reads alerts and CloudTrail records."""
