import re

file_path = 'main.py'
with open(file_path, 'r') as f:
    content = f.read()

# 1. Remove verification_pipeline.initialize()
# We comment it out so the system doesn't try to call it
content = re.sub(
    r'(\s+await self\.verification_pipeline\.initialize\(\))',
    r'#\1',
    content
)

# 2. Remove learning_engine.initialize()
# The new CPU-based learning engine also doesn't need this
content = re.sub(
    r'(\s+await self\.learning_engine\.initialize\(\))',
    r'#\1',
    content
)

with open(file_path, 'w') as f:
    f.write(content)

print("✅ main.py has been synced with the new optimized pipelines.")
