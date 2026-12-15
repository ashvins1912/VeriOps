"""Restricted JSX inline style analysis, never a computed browser layout.

Only intrinsic elements, literal style objects, direct siblings and direct
children. Unknown spreads, computed CSS and dynamic props are not resolved.
"""
import re
from collections import defaultdict

def analyze_jsx(b,path,data,parsed):
    from .deep_system import ts_text,ts_string,ts_object,loc
    def location(node):
        row,col=node.start_point
        return loc(b.project,b.revision,path,row+1,col+1)
    def describe(n):
        opening=n.child_by_field_name("open_tag") if n.type=="jsx_element" else n
        if opening is None:return None
        name=opening.child_by_field_name("name")
        if name is None or name.type!="identifier" or not re.fullmatch(r"[a-z][a-z0-9-]*",ts_text(name,data)):return None
        styles=None;class_seen=False
        for attr in opening.named_children:
            if attr.type=="jsx_expression":return None # spread attributes
            if attr.type!="jsx_attribute":continue
            children=attr.named_children
            if not children:continue
            key=ts_text(children[0],data)
            if key in {"className","class"}:class_seen=True
            if key!="style":continue
            if styles is not None or len(children)!=2 or children[1].type!="jsx_expression":return None
            values=children[1].named_children
            if len(values)!=1:return None
            obj=ts_object(values[0],data)
            if obj is None:return None
            styles={}
            for k,v in obj.items():
                s=ts_string(v,data)
                if s is None and v.type=="number":s=ts_text(v,data)
                if s is None:return None
                styles[k]=s
        if styles is None or class_seen:return None
        return styles
    def px(value):
        if not isinstance(value,str) or not re.fullmatch(r"-?[0-9]{1,5}(?:px)?",value):return None
        return int(value.removesuffix("px"))
    def z(s):return px(s.get("zIndex"))
    def positioned(s):return s.get("position") in {"relative","absolute","fixed","sticky"}
    def dynamic_text(n):
        # Only direct identifier/member expressions, not JSX children,
        # comments, conditionals, arbitrary render calls or nested objects.
        return any(c.type=="jsx_expression" and len(c.named_children)==1 and c.named_children[0].type in {"identifier","member_expression"} for c in n.named_children)
    elements=[n for n,_ in parsed if n.type in {"jsx_element","jsx_self_closing_element"}]
    by_span={(n.start_byte,n.end_byte):n for n in elements}
    known={}
    for n in elements:
        s=describe(n)
        if s is None:continue
        key=(n.start_byte,n.end_byte);known[key]=s
        if n.type=="jsx_element" and dynamic_text(n) and px(s.get("width")) is not None and px(s.get("width"))>0 and s.get("overflow")=="hidden" and s.get("textOverflow")!="ellipsis" and s.get("overflowWrap") not in {"anywhere","break-word"} and s.get("wordBreak") not in {"break-all","break-word"} and "WebkitLineClamp" not in s:
            b.finding("DSA_JSX_DYNAMIC_TEXT_CLIP",location(n),"Dynamic text in a fixed-width inline overflow-hidden container lacks a local truncation or word-break declaration; inspect actual text and computed layout.")
    def direct(n):
        return [c for c in n.named_children if (c.start_byte,c.end_byte) in known and c.type in {"jsx_element","jsx_self_closing_element"}]
    for parent in elements:
        children=direct(parent)
        # Bound quadratic sibling examination.
        if len(children)>40:
            b.gap(path,"ui","sibling_layout_budget_exceeded");continue
        for i,left in enumerate(children):
            a=known[(left.start_byte,left.end_byte)]
            for right in children[i+1:]:
                c=known[(right.start_byte,right.end_byte)]
                # Same local positioning mode and explicit coordinates.
                if a.get("position")==c.get("position") and a.get("position") in {"absolute","fixed"}:
                    def rect(s):return [px(s.get(k)) for k in ("left","top","width","height")]
                    ar,cr=rect(a),rect(c)
                    if None not in ar+cr and min(ar[2:]+cr[2:])>0 and max(ar[0],cr[0])<min(ar[0]+ar[2],cr[0]+cr[2]) and max(ar[1],cr[1])<min(ar[1]+ar[3],cr[1]+cr[3]):
                        b.finding("DSA_JSX_INLINE_OVERLAP",location(right),"Explicit sibling inline rectangles intersect in their declared coordinate space; computed containing block and transforms require review.",steps=[location(left),location(right)])
                for container,cs,sibling,ss in ((left,a,right,c),(right,c,left,a)):
                    if not positioned(cs) or not positioned(ss) or z(cs) is None or z(ss) is None or z(cs)>=z(ss):continue
                    for child in direct(container):
                        inner=known[(child.start_byte,child.end_byte)]
                        if positioned(inner) and z(inner) is not None and z(inner)>z(ss):
                            b.finding("DSA_JSX_STACKING_CONTEXT",location(child),"Positioned child has a higher declared z-index than an adjacent sibling but its positioned parent has a lower z-index; review stacking context and actual overlap.",steps=[location(container),location(child),location(sibling)])
    if elements:b.gap(path,"ui","inline_layout_only_computed_cascade_and_viewport_unverified")
