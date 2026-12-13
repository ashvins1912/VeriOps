"use strict";
const fs=require("node:fs");
const path=require("node:path");
const ts=require(process.argv[2]);
let count=0;
for(const file of process.argv.slice(3)){
  const id=path.basename(file).split(".")[0];
  const source=ts.createSourceFile(file,fs.readFileSync(file,"utf8"),ts.ScriptTarget.Latest,true);
  if(source.parseDiagnostics.length){
    console.log(id+"\terror\t-\t0");
  } else {
    const visit=node=>{
      if ((ts.isImportDeclaration(node)||ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
        const spec=node.moduleSpecifier.text;
        if (/^\.{1,2}\/[A-Za-z0-9_.$/-]{1,398}$/.test(spec)) {
          if(++count>10000)throw Error("symbol budget");
          console.log([id,"import",spec,0].join("\t"));
        }
      }
      let kind=null;
      if(ts.isClassDeclaration(node))kind="class";
      else if(ts.isInterfaceDeclaration(node))kind="interface";
      else if(ts.isEnumDeclaration(node))kind="enum";
      else if(ts.isFunctionDeclaration(node))kind="function";
      else if(ts.isMethodDeclaration(node))kind="method";
      else if(ts.isTypeAliasDeclaration(node))kind="type_alias";
      if(kind && node.name && ts.isIdentifier(node.name) && /^[A-Za-z_$][A-Za-z0-9_$]{0,199}$/.test(node.name.text)){
        if(++count>10000)throw Error("symbol budget");
        const line=source.getLineAndCharacterOfPosition(node.getStart(source)).line+1;
        console.log([id,kind,node.name.text,line].join("\t"));
      }
      ts.forEachChild(node,visit);
    };
    visit(source);
  }
  console.log(id+"\tparsed\t-\t0");
}
