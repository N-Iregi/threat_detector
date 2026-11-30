"""Small helper shared by the CLI modules."""

from api_client_details import ThreatFoxError


def run(func, *args, **kwargs):
    """Call a core function and print friendly errors.

    Returns the function's data, or None when it failed. An empty list or
    dict means "no results", which is not a failure.
    """
    try:
        return func(*args, **kwargs)
    except ValueError as err:
        print("\n❗❗: {}\n".format(err))
    except ThreatFoxError as err:
        print("\n🌍 {}\n".format(err))
    return None
