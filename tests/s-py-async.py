#!/usr/bin/env python3
import asyncio

def worker(value):
    try:
        [].index(value)
    except ValueError:
        return value

def cleanup():
    return 1

async def wait(started):
    try:
        started.set()
        await asyncio.Event().wait()
    finally:
        cleanup()

async def main():
    started = asyncio.Event()
    task = asyncio.create_task(wait(started))
    await started.wait()
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    values = await asyncio.gather(
        *(asyncio.to_thread(worker, i) for i in range(32)))
    assert sum(values) == 496
    print("RESULT 496")

asyncio.run(main())
