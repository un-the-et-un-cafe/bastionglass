# Run one local command with the shell disabled and print its output.
import subprocess

result = subprocess.run(
    ["ls", "-la"], capture_output=True, text=True, shell=False
)
print(result.stdout)
