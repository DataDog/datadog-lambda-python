# Contributing

We love pull requests. For new features, consider opening an issue to discuss the idea first. When you're ready to open a pull request, here's a quick guide.

1. Fork, clone and branch off `main`:
    ```bash
    git clone git@github.com:<your-username>/datadog-lambda-python.git
    git checkout -b <my-branch>
    ```
1. Make your changes. Ensure your code is compatible with Python 3.X. 
1. Test your Lambda function against the locally modified version of Datadog Lambda library.

   - The easiest approach is to create a soft link of the `datadog_lambda` folder in your project's root. Note, this only overrides the `datadog_lambda` module, and you still need to install the `datadog_lambda` package or the Lambda layer to have the required dependencies.

     ```bash
     ln -s /PATH/TO/datadog-lambda-python/datadog_lambda /PATH/TO/MY/PROJECT
     ```

   - Another option is to install the `datadog_lambda` module from the local folder. E.g., add `/PATH/TO/datadog-lambda-python/` to your `requirements.txt`. This approach only work in a Linux environment, because the dependency `ddtrace` utilizes the native C extension.
   - You can also build and publish a Lambda layer to your own AWS account and use it for testing.

     ```bash
     # Build layers using docker
     ./scripts/build_layers.sh

     # Publish the a testing layer to your own AWS account, and the ARN will be returned
     # Example: VERSION=1 REGIONS=us-east-1 LAYERS=Datadog-Python313 ./scripts/publish_layers.sh
     VERSION=<VERSION> REGIONS=<REGION> LAYERS=<LAYER> ./scripts/publish_layers.sh
     ```

1. Ensure the unit tests pass (install Docker if you haven't):
   ```bash
   ./scripts/run_tests.sh
   ```
1. Run the integration tests against your own AWS account and Datadog org (or ask a Datadog member to run):
   ```bash
   BUILD_LAYERS=true DD_API_KEY=<your Datadog api key> ./scripts/run_integration_tests.sh
   ```
1. Update integration test snapshots if needed:
   ```bash
   UPDATE_SNAPSHOTS=true DD_API_KEY=<your Datadog api key> ./scripts/run_integration_tests.sh
   ```
1. The pytest integration suite in `tests/integration` (replacing the snapshot suite) deploys a stack from a SAM template, so it needs the [SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html) (`pip install -r tests/integration/requirements-test.txt`):
   ```bash
   BUILD_LAYERS=true PYTHON_VERSION=3.13 ARCH=amd64 DD_API_KEY=<your Datadog api key> ./scripts/run_integration_pytest.sh
   ```
   `DD_API_KEY_SECRET_ARN=<secrets manager arn>` can stand in for `DD_API_KEY`. The deployed functions read the key from Secrets Manager, so their role must be allowed to read that secret.
   Leave out `PYTHON_VERSION` to run every supported version, one after another.
   The tests that use the Datadog Extension (with a mock intake) use the layer version pinned in `DEFAULT_EXTENSION_LAYER_VERSION` in `tests/integration/harness/settings.py` by default; set `DD_EXTENSION_LAYER_VERSION` to another version number, or to `none` to skip them. In CI this suite only runs in pipelines with `RUN_PYTEST_INTEGRATION_TESTS=true`, as two jobs per runtime: `integration-test-pytest` (library only, no Extension) and `integration-test-pytest-extension` (the Extension tests, using that same pinned version). While iterating, set `KEEP_STACK=true` once, then `INTEGRATION_STACK_NAME=<stack>` to skip redeploying.
1. The pytest suite compares every span tag, outgoing request header, and metric tag against structured snapshots in `tests/integration/expected/` (`<category>/<variant>/<function>/<event>.json`, where the variant is `default` or a runtime override such as `python38` or `python314-amd64`). Requests and metrics are condensed: every event emits the same metrics, so there is one file per function (`metrics/<variant>/<function>.json`), and requests have one file per function (`requests/<variant>/<function>.json`) plus an event file only where an event's requests differ (for example `appsync` on `default`, and the `zstd` `Accept-Encoding` on python314/315). python39 has no files of its own: its snapshots match python38's, so it falls back to them (`SHARED_RUNTIMES` in `tests/integration/harness/snapshots.py`). If the two ever diverge, `dedupe` fails and asks for the alias to be removed. The `cold_start` tag and the DynamoDB-only stream metric (value and tags) are asserted in `tests/integration/test_baseline.py` instead. Unexpected log output (warnings, prints, tracebacks) is not snapshotted: `test_no_unexpected_log_lines` in `tests/integration/test_baseline.py` requires it to be empty, and an intended new line goes on `ALLOWED_LOG_LINES` in that file (Lambda platform lines are filtered by `_PLATFORM_LINE_RES` in `tests/integration/harness/logs.py`). To update the snapshots after an intended change:
   1. Run the suite with `UPDATE_EXPECTED=true`, locally (writes files for that runtime) or in CI with `RUN_PYTEST_INTEGRATION_TESTS=true UPDATE_EXPECTED=true` (each `integration-test-pytest` job saves `tests/integration/expected/` as an artifact; extract all of them into the repo).
   1. Fold the per-run files into defaults plus overrides: `cd tests/integration && python -m harness.snapshots dedupe`.
   1. Review the diff and commit it.
1. Push to your fork and [submit a pull request][pr].

[pr]: https://github.com/your-username/datadog-lambda-python/compare/DataDog:main...main

At this point you're waiting on us. We may suggest some changes or improvements or alternatives.
