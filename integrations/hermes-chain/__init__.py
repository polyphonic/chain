from .source import ChainSource


def register(ctx):
    ctx.register_secret_source(ChainSource())
    if hasattr(ctx, "register_login_backend"):
        from .browser import ChainLogins

        ctx.register_login_backend(ChainLogins())
