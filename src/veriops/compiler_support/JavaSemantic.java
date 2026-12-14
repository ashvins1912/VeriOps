import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import javax.tools.*;
import javax.lang.model.element.Element;
import com.sun.source.tree.*;
import com.sun.source.util.*;

class JavaSemantic {
    public static void main(String[] args) throws Exception {
        Path root = Path.of(args[0]).toAbsolutePath().normalize();
        String empty = args[1];
        List<String> names = Arrays.asList(args).subList(2,args.length);
        List<Path> files = new ArrayList<>();
        Map<Path,Integer> ids = new HashMap<>();
        for(String name:names) {
            Path path=root.resolve(name).normalize();
            if(!path.startsWith(root)) throw new IllegalArgumentException("source path");
            ids.put(path,files.size());files.add(path);
        }
        JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();
        if(compiler==null)System.exit(2);
        DiagnosticCollector<JavaFileObject> diagnostics=new DiagnosticCollector<>();
        PrintWriter out=new PrintWriter(new OutputStreamWriter(System.out,StandardCharsets.UTF_8),true);
        try(StandardJavaFileManager manager=compiler.getStandardFileManager(diagnostics,Locale.ROOT,StandardCharsets.UTF_8)) {
            JavacTask task=(JavacTask)compiler.getTask(null,manager,diagnostics,List.of("-proc:none","-implicit:none","-classpath",empty,"-sourcepath",empty),null,manager.getJavaFileObjectsFromPaths(files));
            List<CompilationUnitTree> units=new ArrayList<>();
            for(CompilationUnitTree unit:task.parse())units.add(unit);
            task.analyze();
            long errors=diagnostics.getDiagnostics().stream().filter(d->d.getKind()==Diagnostic.Kind.ERROR).count();
            out.println("errors\t"+errors);
            if(errors!=0)return;
            Trees trees=Trees.instance(task);
            int[] count={0};
            for(CompilationUnitTree unit:units) {
                Integer caller=ids.get(Path.of(unit.getSourceFile().toUri()).toAbsolutePath().normalize());
                if(caller==null)throw new IllegalStateException("source id");
                new TreePathScanner<Void,Void>() {
                    private void recordCall(Tree node) {
                        Element target=trees.getElement(getCurrentPath());
                        TreePath decl=target==null?null:trees.getPath(target);
                        if(decl!=null) {
                            Integer id=ids.get(Path.of(decl.getCompilationUnit().getSourceFile().toUri()).toAbsolutePath().normalize());
                            long pos=trees.getSourcePositions().getStartPosition(unit,node);
                            if(id!=null&&pos>=0) {
                                if(++count[0]>5000)throw new IllegalStateException("call budget");
                                out.println("call\t"+caller+"\t"+id+"\t"+unit.getLineMap().getLineNumber(pos));
                            }
                        }
                    }
                    @Override public Void visitMethodInvocation(MethodInvocationTree node,Void v) {
                        recordCall(node);
                        return super.visitMethodInvocation(node,v);
                    }
                    @Override public Void visitNewClass(NewClassTree node,Void v) {
                        recordCall(node);
                        return super.visitNewClass(node,v);
                    }
                }.scan(unit,null);
            }
        }
    }
}
