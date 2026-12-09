"""Explicit Ubuntu CLI gate: PHP_BIN must point to a PHP 8 CLI with tokenizer."""
import json
import os
from pathlib import Path
import subprocess
import shutil
import pytest

script=Path(__file__).resolve().parents[1]/"scripts/php_source_review.php"
php=[os.environ.get("PHP_BIN","php")]
if os.environ.get("TEST_PHP_EXTENSION"):
    php.extend(["-n","-d","extension="+os.environ["TEST_PHP_EXTENSION"]])
@pytest.mark.skipif(not shutil.which(php[0]), reason="Owner-side PHP CLI not installed")
def test_php_source_review(tmp_path):
    work=tmp_path
    root=Path(work)
    def run(source):
        file=root/"private.php"
        file.write_text(source)
        return subprocess.run([*php,str(script),str(file)],cwd=root,
                              capture_output=True,text=True,timeout=10)
    result=run("""<?php
file_put_contents('MUST-NOT-EXECUTE', 'sentinel');
echo $_GET['name'];
$db->query($_POST['query']);
curl_init($_REQUEST['dest']);
""")
    assert result.returncode==0,result.stderr
    assert json.loads(result.stdout)["files"][0]["signals"]==[
        {"rule":"review-output-encoding","line":3},{"rule":"review-query-construction","line":4},
        {"rule":"review-resource-destination","line":5}]
    assert "private.php" not in result.stdout and not (root/"MUST-NOT-EXECUTE").exists()
    safe=run("""<?php
// echo $_GET['name'];
echo htmlspecialchars($_GET['name']);
$db->query('SELECT 1');
""")
    assert safe.returncode==0 and json.loads(safe.stdout)["files"][0]["signals"]==[]
    extra=run("""<?php
$db->query('placeholder' . $_POST['suffix']);
eval(base64_decode(''));
""")
    assert json.loads(extra.stdout)["files"][0]["signals"]==[
        {"rule":"review-query-construction","line":2},{"rule":"review-dynamic-code","line":3}]
    assert run("<?php echo (").returncode==2
    assert run(" "*1048577).returncode==2
    assert subprocess.run([*php,str(script),"php://stdin"],capture_output=True).returncode==2
    print("PHP source review passed: direct signals, safe controls, privacy, non-execution, limits and invalid input.")
