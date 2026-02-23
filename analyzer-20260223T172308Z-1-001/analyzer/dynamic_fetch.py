import subprocess
import sys
import os

def capture_screenshot(url: str, output_path="screenshots/site.png") -> dict:
    try:
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        subprocess.run(
            [
                sys.executable,
                "analyzer/screenshot_worker.py",
                url,
                output_path
            ],
            check=True
        )

        return {
            "success": True,
            "screenshot_path": output_path
        }

    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }
