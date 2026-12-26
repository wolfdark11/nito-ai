class RetryableExecutionError(Exception):
    """Signal that an executor failure may succeed if attempted again."""
