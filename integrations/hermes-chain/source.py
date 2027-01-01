from agent.secret_sources.base import ErrorKind, FetchResult, SecretSource, is_valid_env_name

from .client import ChainError, command, read_fields, reference


class ChainSource(SecretSource):
    name = "chain"
    label = "Chain"
    shape = "mapped"
    api_version = 1

    def fetch(self, cfg, home_path):
        if not isinstance(cfg, dict) or cfg.get("enabled") is not True:
            return FetchResult()
        bindings = cfg.get("env")
        if not isinstance(bindings, dict) or not 1 <= len(bindings) <= 20:
            return FetchResult(error="Configure 1–20 explicit Chain field bindings.",
                               error_kind=ErrorKind.NOT_CONFIGURED)
        try:
            refs = {}
            for name, value in bindings.items():
                if not isinstance(name, str) or not is_valid_env_name(name) or not name.isascii() or not name.isidentifier():
                    raise ValueError
                refs[name] = reference(value)
            argv = command(cfg, "hermes-startup", no_prompt=True)
        except ChainError as exc:
            return FetchResult(error=str(exc), error_kind=exc.kind)
        except (OSError, ValueError):
            return FetchResult(error="Invalid Chain configuration or field reference.", error_kind=ErrorKind.REF_INVALID)
        try:
            values = read_fields(argv, refs, timeout=min(15, self.fetch_timeout_seconds(cfg)))
            return FetchResult(secrets=values)
        except ChainError as exc:
            return FetchResult(error=str(exc), error_kind=exc.kind)
        except Exception:
            return FetchResult(error="Chain transport unavailable.", error_kind=ErrorKind.INTERNAL)
