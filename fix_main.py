import re

path = 'main.py'
with open(path, 'r') as f:
    content = f.read()

# The pattern looks for the VerificationPipeline instantiation and removes the second argument
# Old: VerificationPipeline(self.orchestrator.redis, self.config['ollama_ports'])
# New: VerificationPipeline(self.orchestrator.redis)

pattern = r"(self\.verification_pipeline = VerificationPipeline\(\s*self\.orchestrator\.redis),\s*self\.config\['ollama_ports'\]\s*\)"
replacement = r"\1)"

new_content = re.sub(pattern, replacement, content)

# Double check if it was replaced, if not, try a more generic regex for safety
if new_content == content:
    content = content.replace(
        "self.verification_pipeline = VerificationPipeline(\n            self.orchestrator.redis,\n            self.config['ollama_ports']\n        )",
        "self.verification_pipeline = VerificationPipeline(self.orchestrator.redis)"
    )
else:
    content = new_content

with open(path, 'w') as f:
    f.write(content)

print("✅ main.py has been patched to match the new pipeline.")
