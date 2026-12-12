"""Fast controller unit tests with local throwaway Git repositories."""
import os
from pathlib import Path
import tempfile
import unittest
import orchestrate as ar

class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.accepted=self.root/"accepted"
        self.accepted.mkdir()
        ar.git(self.accepted,"init","-q")
        ar.git(self.accepted,"config","user.name","test")
        ar.git(self.accepted,"config","user.email","test@localhost")
        for f in ar.ALLOWED:
            p=self.accepted/f;p.parent.mkdir(exist_ok=True);p.write_text("original\n")
        (self.accepted/"tests").mkdir()
        (self.accepted/"tests/test.py").write_text("fixed\n")
        ar.git(self.accepted,"add",".")
        ar.git(self.accepted,"commit","-m","fixture")
        self.base=ar.git(self.accepted,"rev-parse","HEAD")
        self.worker=self.root/"worker"
        ar.clone(self.accepted,self.worker,self.base)
    def tearDown(self):
        self.tmp.cleanup()
    def test_valid_patch(self):
        p=self.worker/ar.ALLOWED[0];p.write_text("candidate\n")
        self.assertEqual(ar.collect_candidate(self.worker,self.accepted,self.base),
                         {ar.ALLOWED[0]:b"candidate\n"})
    def test_modified_test_rejected(self):
        (self.worker/"tests/test.py").write_text("cheated\n")
        with self.assertRaises(ValueError):
            ar.collect_candidate(self.worker,self.accepted,self.base)
    def test_new_file_rejected(self):
        (self.worker/"new").write_text("out of scope")
        with self.assertRaises(ValueError):
            ar.collect_candidate(self.worker,self.accepted,self.base)
    def test_staged_rejected(self):
        p=self.worker/ar.ALLOWED[0];p.write_text("candidate\n")
        ar.git(self.worker,"add",ar.ALLOWED[0])
        with self.assertRaises(ValueError):
            ar.collect_candidate(self.worker,self.accepted,self.base)
    def test_head_change_rejected(self):
        ar.git(self.worker,"commit","--allow-empty","-m","not allowed")
        with self.assertRaises(ValueError):
            ar.collect_candidate(self.worker,self.accepted,self.base)
    def test_comparison(self):
        common={"evaluator_sha256":"x","python":"3.12","repeat":1,"timeout":35}
        a={**common,"checks":{"x":False,"y":True}}
        b={**common,"checks":{"x":True,"y":False}}
        self.assertEqual(ar.comparison(a,b),(["x"],["y"]))
        self.assertEqual(ar.comparison(a,{**common,"checks":{"x":True,"y":True}}),(["x"],[]))
        with self.assertRaises(RuntimeError): ar.comparison(a,{**b,"repeat":2})
    def test_fast_forward(self):
        candidate=self.root/"candidate"
        ar.clone(self.accepted,candidate,self.base)
        (candidate/ar.ALLOWED[0]).write_text("improved")
        ar.git(candidate,"add",ar.ALLOWED[0])
        ar.git(candidate,"commit","-m","valid candidate")
        commit=ar.git(candidate,"rev-parse","HEAD")
        ar.git(self.accepted,"fetch","--no-tags",str(candidate),commit)
        ar.git(self.accepted,"merge","--ff-only","FETCH_HEAD")
        self.assertEqual(ar.git(self.accepted,"rev-parse","HEAD"),commit)

    def test_timeout(self):
        rc,_=ar.execute(["sleep","10"],self.root,self.root/"test.log",0.1)
        self.assertEqual(rc,124)

if __name__=="__main__":
    unittest.main()
