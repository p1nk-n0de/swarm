import re

with open('verification_pipeline.py', 'r') as f:
    content = f.read()

# 1. Fix the Variable Name (meta -> metadata)
# We look for the dataclass definition fields
content = re.sub(r'\s+meta: Dict', '    metadata: Dict', content)

# 2. Fix the Networking (localhost -> container names)
# Replace the dynamic port logic with hardcoded container hosts
content = content.replace(
    'OllamaClient(port=ollama_ports[0])', 
    'OllamaClient(host="ollama-mistral", port=11434)'
)
content = content.replace(
    'OllamaClient(port=ollama_ports[1])', 
    'OllamaClient(host="ollama-mixtral", port=11434)'
)
content = content.replace(
    'OllamaClient(port=ollama_ports[2])', 
    'OllamaClient(host="ollama-deepseek", port=11434)'
)

# 3. Fix the Memory Crash (Downgrade Stage 2 Model)
content = content.replace('mixtral:8x7b-instruct', 'mistral:latest')

with open('verification_pipeline.py', 'w') as f:
    f.write(content)

print("✅ verification_pipeline.py has been patched successfully.")
