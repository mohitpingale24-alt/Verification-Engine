FROM cgr.dev/chainguard/python@sha256:996acbcf4149df29073e8063aa0fe504f548eb019c37b80828d1465f9dfdbb54
COPY --chmod=0444 payments-2.0.py /payments.py
USER 65532:65532
ENTRYPOINT ["/usr/bin/python", "-I", "-B", "/payments.py"]
