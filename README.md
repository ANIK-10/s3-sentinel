# S3 Sentinel · demo

A public demo of the S3 Sentinel console: behaviour-based detection of attacks on Amazon S3 (data theft, ransomware, sabotage).
Open it at **https://anik-10.github.io/s3-sentinel/**.

Every result here was worked out in advance with the console's own code, the same detection code as the AWS Lambdas, and the page plays
it back. Nothing here contacts AWS, and nothing you do on the page is sent anywhere. These files are the built site only, made by
`scripts/build_pages.py` in the S3 Sentinel project: change the project, then build again, rather than editing them.

## The data

* **Test company (laboratory F7)**: a simulated company made by the S3 Sentinel project, with 16 everyday users and 17 recorded attacks.
* **BOTSv3**: Splunk's Boss of the SOC v3 dataset, [CC0 1.0](https://github.com/splunk/botsv3). As its README warns, it may contain
  offensive language.

Built 2026-12-10.
