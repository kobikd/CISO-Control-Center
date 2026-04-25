# Placeholder — real Celery task added in Task 19.
# Stub exists so patch("workers.web_recon.run_web_recon.delay") resolves in tests.

class _Stub:
    def delay(self, *args, **kwargs):
        raise RuntimeError("placeholder run_web_recon called outside of a test mock")

run_web_recon = _Stub()
refresh_all_domains = _Stub()
