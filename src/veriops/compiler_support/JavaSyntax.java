import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import javax.tools.*;
import com.sun.source.tree.*;
import com.sun.source.util.*;

class JavaSyntax {
    public static void main(String[] args) throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) System.exit(2);
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        PrintWriter out = new PrintWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8), true);
        try (StandardJavaFileManager manager = compiler.getStandardFileManager(diagnostics, Locale.ROOT, StandardCharsets.UTF_8)) {
            JavacTask task = (JavacTask) compiler.getTask(null, manager, diagnostics,
                List.of("-proc:none"), null, manager.getJavaFileObjectsFromStrings(Arrays.asList(args)));
            Trees trees = Trees.instance(task);
            int[] count = {0};
            for (CompilationUnitTree unit : task.parse()) {
                String filename = Path.of(unit.getSourceFile().toUri()).getFileName().toString();
                String id = filename.substring(0, filename.indexOf('.'));
                for (ImportTree entry : unit.getImports()) {
                    String imported = entry.getQualifiedIdentifier().toString();
                    if (!entry.isStatic() && imported.matches("[A-Za-z_$][A-Za-z0-9_$.]{0,399}") && ++count[0] <= 10000)
                        out.println(id+"\timport\t"+imported+"\t0");
                }
                String pkg = unit.getPackageName() == null ? "" : unit.getPackageName().toString()+".";
                for (Tree declaration : unit.getTypeDecls()) {
                    if (declaration instanceof ClassTree type) {
                        String qualified = pkg+type.getSimpleName();
                        if (qualified.matches("[A-Za-z_$][A-Za-z0-9_$.]{0,399}") && ++count[0] <= 10000)
                            out.println(id+"\tqualified_type\t"+qualified+"\t0");
                    }
                }
                if(count[0]>10000) throw new IllegalStateException("symbol budget");
                new TreeScanner<Void, Void>() {
                    void emit(Tree node, String kind, String name) {
                        if (!name.matches("[A-Za-z_$][A-Za-z0-9_$]{0,199}")) return;
                        if (++count[0] > 10000) throw new IllegalStateException("symbol budget");
                        long pos = trees.getSourcePositions().getStartPosition(unit, node);
                        if (pos >= 0) out.println(id+"\t"+kind+"\t"+name+"\t"+unit.getLineMap().getLineNumber(pos));
                    }
                    @Override public Void visitClass(ClassTree node, Void v) {
                        String kind = switch(node.getKind()) {
                            case INTERFACE, ANNOTATION_TYPE -> "interface";
                            case ENUM -> "enum";
                            case RECORD -> "record";
                            default -> "class";
                        };
                        emit(node, kind, node.getSimpleName().toString());
                        return super.visitClass(node,v);
                    }
                    @Override public Void visitMethod(MethodTree node, Void v) {
                        emit(node,"method",node.getName().toString());
                        return super.visitMethod(node,v);
                    }
                }.scan(unit,null);
                out.println(id+"\tparsed\t-\t0");
            }
            Set<String> bad = new HashSet<>();
            for (Diagnostic<? extends JavaFileObject> d: diagnostics.getDiagnostics()) {
                if(d.getKind()==Diagnostic.Kind.ERROR && d.getSource()!=null) {
                    String filename=Path.of(d.getSource().toUri()).getFileName().toString();
                    bad.add(filename.substring(0,filename.indexOf('.')));
                }
            }
            for(String id:bad) out.println(id+"\terror\t-\t0");
        }
    }
}
