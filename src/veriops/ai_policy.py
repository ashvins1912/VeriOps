"""Conservative AI-specific structural checks. Findings are review leads."""
import ast
import re

AI_CONTEXT=re.compile(r"\b(?:langchain|llama_index|llamaindex|openai|anthropic|genai|ChatClient|ChatOpenAI|generateText|streamText|llm|chat_model|vectorstore|vector_store|agent)\b",re.I)
SECRET=re.compile(r"(?<![\w-])(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{35}|hf_[A-Za-z0-9]{20,})(?![\w-])")

def evaluate_ai(source,tree,rule,emit,phi_python,phi_nonpython,masked_code):
    kind=rule["kind"]
    if kind=="ai_secret":
        for match in SECRET.finditer(source):
            emit(source.count("\n",0,match.start())+1,"Provider credential-shaped literal [redacted]",match[0])
        return
    if not AI_CONTEXT.search(source):
        return
    if kind in {"ai_prompt","ai_output"}:
        # Reuse bounded alias tracking, with AI context and typed call names.
        effective={**rule}
        if kind=="ai_prompt":
            effective["sinks"]=[*rule["sinks"],"create","messages","call","prompt"]
        if tree is not None:
            phi_python(tree,effective,emit)
        else:
            phi_nonpython(source,effective,emit)
        if kind=="ai_output":
            for match in re.finditer(r"dangerouslySetInnerHTML\s*=\s*\{[^;\n]{0,1000}(?:agent_output|model_output|llm_output|completion|response)",masked_code(source)):
                emit(source.count("\n",0,match.start())+1,"Model-output-shaped value rendered as raw HTML",match[0])
        return
    if kind=="ai_tool" and tree is not None:
        for node in ast.walk(tree):
            if not isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                continue
            decorator=" ".join(ast.unparse(d) for d in node.decorator_list)
            if re.search(r"\b(?:tool|function_tool)\b",decorator) and re.search(r"(?:delete|write|payment|transfer|update|remove)",node.name,re.I):
                if not re.search(r"\b(?:authorize|require_approval|confirm|check_permission|require_role)\s*\(",ast.unparse(node)):
                    emit(node.lineno,"Mutating AI tool lacks recognized authorization or approval",node.name)
    if kind=="ai_rag":
        code=masked_code(source) if tree is None else source
        for m in re.finditer(r"\.(?:similarity_search|similaritySearch|as_retriever|vectorSearch|query_vectors)\s*\(([^;\n]{0,1000})",code):
            if not re.search(r"\b(?:tenant_id|org_id|principal|user_id|access_filter)\b",m[1]):
                emit(code.count("\n",0,m.start())+1,"Vector retrieval without recognized tenant/principal constraint",m[0])
