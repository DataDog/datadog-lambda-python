# Runs the newest published Datadog Extension in the Lambda emulator and exports
# its /info response as info.json (see scripts/run_integration_tests.sh). The
# extension runs in a build step because the CI runners have image builders
# (buildx) but no Docker daemon, so "docker run" and "docker pull" don't work
# there.

ARG LAMBDA_PYTHON_IMAGE=public.ecr.aws/lambda/python:3.13

# Pulled from public ECR, not the internal mirror: a mirror would serve the
# last synced extension, not the newest one.
FROM public.ecr.aws/datadog/lambda-extension:latest AS extension

FROM ${LAMBDA_PYTHON_IMAGE} AS fetch
COPY --from=extension /opt/extensions/ /opt/extensions/
COPY extension_info.py /var/task/
# Without this flush strategy, the invocation hangs in the Lambda emulator.
ENV AWS_REGION=eu-west-1 AWS_LAMBDA_FUNCTION_TIMEOUT=10 \
    DD_SERVERLESS_FLUSH_STRATEGY=continuously,1000
# --network=none gives the step a network namespace of its own. The CI builder
# otherwise shares one with other services, which can already listen on 8080
# (the emulator's port) or 8126 (an agent's, whose /info would be read in place
# of the extension's). The check fails the build if isolation doesn't hold.
RUN --network=none \
    for port in 8080 8126; do \
      curl -s --noproxy '*' --max-time 2 -o /dev/null "http://127.0.0.1:$port/"; \
      if [ $? -ne 7 ]; then \
        echo "Another process listens on port $port in this build step" >&2; \
        exit 1; \
      fi; \
    done; \
    DD_API_KEY=fake /lambda-entrypoint.sh extension_info.handler & \
    curl -sS --fail --noproxy '*' --retry 10 --retry-connrefused --retry-delay 1 --max-time 20 \
      -d '{}' http://127.0.0.1:8080/2015-03-31/functions/function/invocations -o /tmp/info.json; \
    cat /tmp/info.json; grep -q endpoints /tmp/info.json

FROM scratch
COPY --from=fetch /tmp/info.json /info.json
