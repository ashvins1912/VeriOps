"""CycloneDX-compatible inventory of observable AI asset references."""
import json
import re
import hashlib
from pathlib import PurePosixPath
from .tracked import tracked
from .security import redact_data
ASSETS={
 "library":r"\b(?:openai|anthropic|google-genai|langchain(?:-[a-z]+)?|llama[-_]index|spring-ai|transformers|vllm|ollama|@ai-sdk/[a-z-]+)\b",
 "model":r"\b(?:gpt-[a-z0-9.-]+|claude-[a-z0-9.-]+|gemini-[a-z0-9.-]+|llama[-a-z0-9.]+|qwen[-a-z0-9.]+)\b",
 "vector-store":r"\b(?:pgvector|pinecone|qdrant|chromadb|milvus|weaviate)\b"}
def aibom(root,approved=None,ref=None):
    ref,items,skipped=tracked(root,ref,select=lambda p:PurePosixPath(p).suffix in {".py",".js",".ts",".jsx",".tsx",".java",".toml",".json",".txt",".xml",".gradle",".yaml",".yml"})
    from .qa_inputs import validate_local
    validate_local("aibom",{"approved":approved})
    approved={k:{v.lower() for v in values} for k,values in approved.items()} if approved is not None else None
    assets={};parse_errors=0
    def add(kind,name,path,line):
        if not re.fullmatch(r"[A-Za-z0-9@/_:.+-]{1,150}",name):return
        assets.setdefault((kind,name.lower()),[]).append({"file":path,"line":line})
    for path,source in items:
        for kind,pattern in ASSETS.items():
            for m in re.finditer(pattern,source,re.I):
                add(kind,m[0],path,source.count("\n",0,m.start())+1)
        if path.endswith(("mcp.json","config.toml")):
            try:
                import tomllib
                obj=tomllib.loads(source) if path.endswith(".toml") else json.loads(source)
                entries=obj.get("mcpServers",obj.get("mcp_servers",obj.get("servers",{})))
                for name in entries: add("mcp-server",name,path,1)
            except (ValueError,AttributeError,TypeError):parse_errors+=1
    components=[];findings=[];omitted_locations=0
    for (kind,name),locations in sorted(assets.items()):
        locations=list({(v["file"],v["line"]):v for v in locations}.values())
        omitted_locations+=max(0,len(locations)-100)
        ident=hashlib.sha256((kind+":"+name).encode()).hexdigest()
        components.append({"type":"machine-learning-model" if kind=="model" else "library" if kind=="library" else "application","name":name,"bom-ref":ident,"properties":[{"name":"veriops:asset-kind","value":kind},{"name":"veriops:locations","value":json.dumps(locations[:100])}]})
        if approved is not None and kind in {"model","mcp-server"} and name not in approved.get(kind,[]):
            findings.append({"rule_id":"SHADOW_AI_MODEL" if kind=="model" else "UNAPPROVED_MCP_SERVER","name":name,"locations":locations[:100]})
    return redact_data({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"properties":[{"name":"veriops:revision","value":ref},{"name":"veriops:skipped","value":str(skipped)},{"name":"veriops:parse-errors","value":str(parse_errors)},{"name":"veriops:omitted-locations","value":str(omitted_locations)},{"name":"veriops:review-leads","value":json.dumps(findings)}]},"components":components})
