"use strict";
async function phpSourceCounts(file) {
    if (!file) return null;
    if (file.size > 2*1024*1024) throw Error("PHP source review exceeds 2 MiB.");
    let doc;
    try { doc=JSON.parse(await file.text()); } catch { throw Error("Invalid PHP source review JSON."); }
    if (doc?.format!=="security360-php-source-1" || !Array.isArray(doc.files) ||
        doc.files.length<1 || doc.files.length>128) throw Error("Expected Security360 PHP source review output.");
    const counts={files:doc.files.length,output_encoding:0,query_construction:0,resource_destination:0,dynamic_code:0};
    const rules=new Map([["review-output-encoding","output_encoding"],["review-query-construction","query_construction"],
        ["review-resource-destination","resource_destination"],["review-dynamic-code","dynamic_code"]]);
    doc.files.forEach((row,i)=>{
        if (row?.input!==i+1 || !Array.isArray(row.signals)) throw Error("Invalid PHP source input record.");
        for (const signal of row.signals) {
            const key=rules.get(signal?.rule);
            if (!key || !Number.isSafeInteger(signal.line) || signal.line<1 || ++counts[key]>10000)
                throw Error("Invalid or oversized PHP source review.");
        }
    });
    return counts;
}
if (typeof module !== "undefined") module.exports=phpSourceCounts;
