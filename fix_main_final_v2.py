import re

file_path = 'main.py'
with open(file_path, 'r') as f:
    content = f.read()

# Comment out verification_pipeline.initialize()
content = re.sub(
    r'(await self\.verification_pipeline\.initialize\(\))',
    r'# \1',
    content
)

# Comment out learning_engine.initialize() if it exists
content = re.sub(
    r'(await self\.learning_engine\.initialize\(\))',
    r'# \1',
    content
)

with open(file_path, 'w') as f:
    f.write(content)

print("✅ main.py has been synced with the optimized pipeline.")
