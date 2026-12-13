"""Real toolchain integration; run explicitly with the native CI job."""
import json
from pathlib import Path
import subprocess
import pytest
from veriops.adapters import native_run
from veriops.pipeline import heal

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()

def write(root,path,content):
    dest=root/path
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(content)

@pytest.mark.parametrize("adapter",["node","maven","gradle"])
def test_native_red_green(tmp_path,adapter):
    root=tmp_path/"repo"
    root.mkdir()
    git(root,"init","-q")
    write(root,".gitignore","target/\nbuild/\n.gradle/\nnode_modules/\n")
    if adapter=="node":
        source="src/order.js"
        bad="module.exports = () => 'bad';\n"
        good=bad.replace("'bad'","'ok'")
        write(root,"test/order.test.js","const test=require('node:test'); const assert=require('node:assert/strict'); const order=require('../src/order'); test('order',()=>assert.equal(order(),'ok'));\n")
        write(root,"test/control.test.js","const test=require('node:test'); test('control',()=>{});\n")
    else:
        source="src/main/java/Order.java"
        bad='public class Order { public String status(){ return "bad"; } }\n'
        good=bad.replace('"bad"','"ok"')
        write(root,"src/test/java/OrderTest.java",'import org.junit.Test; import static org.junit.Assert.*; public class OrderTest { @Test public void order(){ assertEquals("ok", new Order().status()); } @Test public void control(){ assertTrue(true); } }\n')
        if adapter=="maven":
            write(root,"pom.xml",'<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>order</artifactId><version>1.0</version><properties><maven.compiler.source>17</maven.compiler.source><maven.compiler.target>17</maven.compiler.target></properties><dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency></dependencies><build><plugins><plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-surefire-plugin</artifactId><version>3.5.2</version></plugin></plugins></build></project>')
        else:
            write(root,"settings.gradle","rootProject.name = 'order'\n")
            write(root,"build.gradle","plugins { id 'java' }\nrepositories { mavenCentral() }\ndependencies { testImplementation 'junit:junit:4.13.2' }\n")
    write(root,source,bad)
    git(root,"add",".")
    git(root,"-c","user.name=CI","-c","user.email=ci@example.invalid","commit","-qm","RED")
    ref=git(root,"rev-parse","HEAD")
    pre=tmp_path/"pre"
    pre.mkdir()
    red=native_run(root,pre,"red",adapter)
    assert red["exit_code"]!=0 and len(red["failures"])==1 and not red["errors"]
    write(root,source,good)
    patch=git(root,"diff","--",source)
    git(root,"restore",source)
    recipe=tmp_path/"recipe.json"
    write(tmp_path,"candidate.patch",patch+"\n")
    recipe.write_text(json.dumps({"baseline_ref":ref,"adapter":adapter,"patch":"candidate.patch","expected_failures":red["failures"]}))
    result=heal(root,recipe,tmp_path/"result")
    assert result["status"]=="verified"
    assert result["green"]["exit_code"]==0
    assert result["green"]["tests"]>=2
    assert (root/source).read_text()==bad
