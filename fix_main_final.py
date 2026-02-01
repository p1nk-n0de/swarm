import re

file_path = 'main.py'
with open(file_path, 'r') as f:
    content = f.read()

# Replace the old initialization with the new one (removing the second argument)
# Pattern matches: self.verification_pipeline = VerificationPipeline(ARG1, ARG2)
# Replaces with: self.verification_pipeline = VerificationPipeline(ARG1)
content = re.sub(
    r'self\.verification_pipeline = VerificationPipeline\(\s*self\.orchestrator\.redis,\s*self\.config\[\'ollama_ports\'\]\s*\)',
    'self.verification_pipeline = VerificationPipeline(self.orchestrator.redis)',
    content
)

with open(file_path, 'w') as f:
    f.write(content)
print("✅ main.py patched.")
