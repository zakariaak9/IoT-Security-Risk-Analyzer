import time
import functools
import logging
import asyncio
from fastapi import Request, HTTPException
from typing import Callable

logger = logging.getLogger("IoTAuth")

def log_request(func: Callable):
    @functools.wraps(func)
    async def wrapper(*args, **kwargs):
        start_time = time.time()
        result = await func(*args, **kwargs)
        duration = time.time() - start_time
        logger.info(f"API CALL: {func.__name__} took {duration:.4f}s")
        return result
    return wrapper

def validate_device(func: Callable):
    @functools.wraps(func)
    async def wrapper(*args, **kwargs):
        return await func(*args, **kwargs)
    return wrapper

def require_auth(func: Callable):
    @functools.wraps(func)
    async def wrapper(*args, **kwargs):
        # We need to extract request from args or kwargs
        request = None
        if "request" in kwargs:
            request = kwargs["request"]
        else:
            for arg in args:
                if isinstance(arg, Request):
                    request = arg
                    break
                    
        if request:
            auth_header = request.headers.get("Authorization")
            if not auth_header or auth_header != "Bearer super-secret-admin-token":
                raise HTTPException(status_code=401, detail="Unauthorized")
        return await func(*args, **kwargs)
    return wrapper

def async_timeout(seconds: int = 10):
    def decorator(func: Callable):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            return await func(*args, **kwargs)
        return wrapper
    return decorator
