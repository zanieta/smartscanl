<?php
declare(strict_types=1);
// Offline review of explicitly selected files. Never include the reviewed program.
function reviewSource(string $source): array {
    $tokens = [];
    foreach (token_get_all($source, TOKEN_PARSE) as $t) {
        if (is_array($t) && in_array($t[0], [T_WHITESPACE,T_COMMENT,T_DOC_COMMENT], true)) continue;
        $tokens[] = $t;
    }
    $hits = [];
    $isInput = static function ($t): bool {
        return is_array($t) && $t[0] === T_VARIABLE &&
            in_array($t[1], ['$_GET','$_POST','$_REQUEST','$_COOKIE'], true);
    };
    foreach ($tokens as $i => $t) {
        if (!is_array($t)) continue;
        [$type,$name,$line] = $t;
        $next = $tokens[$i+1] ?? null;
        $arg = $tokens[$i+2] ?? null;
        $rule = null;
        if (in_array($type,[T_ECHO,T_PRINT,T_OPEN_TAG_WITH_ECHO],true) &&
            ($isInput($next) || ($next === '(' && $isInput($arg)))) {
            $rule = 'review-output-encoding';
        } elseif ($type === T_EVAL && $next === '(' && $isInput($arg)) {
            $rule = 'review-dynamic-code';
        } elseif ($type === T_EVAL && $next === '(' && is_array($arg) && $arg[0]===T_STRING &&
            in_array(strtolower($arg[1]),['base64_decode','gzinflate','gzuncompress'],true) &&
            ($tokens[$i+3] ?? null)==='(') {
            $rule = 'review-dynamic-code';
        } elseif ($type === T_STRING && strtolower($name)==='query' && $next==='(' &&
            is_array($tokens[$i-1] ?? null) && $tokens[$i-1][0]===T_OBJECT_OPERATOR &&
            is_array($arg) && $arg[0]===T_CONSTANT_ENCAPSED_STRING &&
            ($tokens[$i+3] ?? null)==='.' && $isInput($tokens[$i+4] ?? null)) {
            $rule = 'review-query-construction';
        } elseif ($type === T_STRING && $next === '(' && $isInput($arg)) {
            $prev = $tokens[$i-1] ?? null;
            $method = is_array($prev) && $prev[0] === T_OBJECT_OPERATOR;
            if ($method && strtolower($name) === 'query') $rule = 'review-query-construction';
            if (!$method && in_array(strtolower($name),['curl_init','file_get_contents'],true))
                $rule = 'review-resource-destination';
        }
        if ($rule !== null) $hits[] = ['rule'=>$rule,'line'=>$line];
    }
    return $hits;
}

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
if ($argc < 2 || $argc > 129) { fwrite(STDERR,"Supply 1 to 128 local PHP source files.\n"); exit(2); }
$rows = []; $budget = 16777216;
foreach (array_slice($argv,1) as $index => $path) {
    if (str_contains($path,'://') || is_link($path) || !is_file($path)) {
        fwrite(STDERR,"Not a regular local source file at input ".($index+1).".\n"); exit(2);
    }
    $data = @file_get_contents($path,false,null,0,1048577);
    if ($data === false || strlen($data)>1048576 || ($budget-=strlen($data))<0) {
        fwrite(STDERR,"Unreadable input or size limit exceeded.\n"); exit(2);
    }
    try { $rows[] = ['input'=>$index+1,'signals'=>reviewSource($data)]; }
    catch (ParseError $e) { fwrite(STDERR,"Unsupported PHP syntax at input ".($index+1).".\n"); exit(2); }
}
$json=json_encode(['format'=>'security360-php-source-1','files'=>$rows],JSON_THROW_ON_ERROR);
if (strlen($json)>=2097152) { fwrite(STDERR,"Report exceeds import limit; select fewer files.\n"); exit(2); }
echo $json."\n";
