"use strict";
const fs=require("node:fs"),path=require("node:path");
const modulePath=process.argv[2],ts=require(modulePath);
const root=path.resolve(process.argv[3]),libRoot=path.dirname(modulePath);
const files=process.argv.slice(5).map(p=>path.resolve(root,p));
const ids=new Map(files.map((p,i)=>[p,i]));
const normalize=p=>path.resolve(p);
const within=(p,dir)=>p===dir||p.startsWith(dir+path.sep);
function allowed(p){
  const x=normalize(p);
  return ids.has(x)||(path.dirname(x)===libRoot&&/^lib(?:\.[a-zA-Z0-9.-]+)?\.d\.ts$/.test(path.basename(x)));
}
const options={noEmit:true,strict:true,skipLibCheck:true,types:[],target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,moduleResolution:ts.ModuleResolutionKind.Node10,allowJs:true,checkJs:true,jsx:ts.JsxEmit.ReactJSX};
const host=ts.createCompilerHost(options);
host.getCurrentDirectory=()=>root;
host.fileExists=p=>allowed(p)&&fs.existsSync(normalize(p));
host.readFile=p=>allowed(p)&&fs.existsSync(normalize(p))?fs.readFileSync(normalize(p),"utf8"):undefined;
host.directoryExists=p=>{const x=normalize(p);return within(x,root)&&fs.existsSync(x)||x===libRoot;};
host.getDirectories=()=>[];
host.realpath=p=>normalize(p);
host.getSourceFile=(name,lang)=>{const raw=host.readFile(name);return raw===undefined?undefined:ts.createSourceFile(name,raw,lang,true);};
const program=ts.createProgram(files,options,host);
const errors=ts.getPreEmitDiagnostics(program).filter(d=>d.category===ts.DiagnosticCategory.Error).length;
console.log("errors\t"+errors);
if(errors===0){
  const checker=program.getTypeChecker();let count=0;
  for(const source of program.getSourceFiles()){
    const from=ids.get(normalize(source.fileName));
    if(from===undefined)continue;
    function visit(node){
      if(ts.isCallExpression(node)||ts.isNewExpression(node)){
        const signature=checker.getResolvedSignature(node);
        const declaration=signature&&signature.getDeclaration();
        const to=declaration&&ids.get(normalize(declaration.getSourceFile().fileName));
        if(to!==undefined){
          if(++count>5000)throw Error("call budget");
          const line=source.getLineAndCharacterOfPosition(node.getStart(source)).line+1;
          console.log(["call",from,to,line].join("\t"));
        }
      }
      ts.forEachChild(node,visit);
    }
    visit(source);
  }
}
