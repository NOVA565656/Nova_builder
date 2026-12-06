import os
import tempfile
from auditor.analyzer import Analyzer

def test_analyzer_detects_secrets():
    with tempfile.TemporaryDirectory() as tmpdir:
        test_file = os.path.join(tmpdir, "config.py")
        with open(test_file, "w") as f:
            f.write("API_KEY = 'sk_" "live_1234567890abcdef12345678'\n")
            f.write("PASSWORD = 'supersecretpassword'\n")

        analyzer = Analyzer(tmpdir)
        findings = analyzer.analyze_repository(["config.py"])

        assert len(findings) >= 2
        types = [f["type"] for f in findings]
        assert "Secret" in types
        descriptions = [f["description"] for f in findings]
        assert any("Stripe Live Secret Key" in d for d in descriptions)

def test_analyzer_detects_injections():
    with tempfile.TemporaryDirectory() as tmpdir:
        test_file = os.path.join(tmpdir, "app.py")
        with open(test_file, "w") as f:
            f.write("import os\n")
            f.write("os.system(user_input)\n")
            f.write("subprocess.run(cmd, shell=True)\n")

        analyzer = Analyzer(tmpdir)
        findings = analyzer.analyze_repository(["app.py"])

        assert len(findings) >= 2
        injections = [f for f in findings if f["type"] == "Injection"]
        assert len(injections) >= 2

def test_analyzer_detects_logic_gaps():
    with tempfile.TemporaryDirectory() as tmpdir:
        test_file = os.path.join(tmpdir, "utils.py")
        with open(test_file, "w") as f:
            f.write("f = open('data.txt')\n")
            f.write("except:\n    pass\n")

        analyzer = Analyzer(tmpdir)
        findings = analyzer.analyze_repository(["utils.py"])

        assert len(findings) >= 2
        logic_gaps = [f for f in findings if f["category"] == "Logic Gap"]
        assert len(logic_gaps) >= 2
        assert any("Resource Leak" in f["description"] for f in logic_gaps)
