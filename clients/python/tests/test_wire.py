import json, unittest
from yuce.wire import wire_quote as span
def make(t):return {'jsonrpc':'2.0','id':2,'result':{'content':[dict(type='text',text=t)]}}
def trial():
    passes=blocked=0
    for s in ['Short statement 57','\u041f\u0435\u0440\u0435\u0434\u0430\u0442\u044c \xab\u0434\u0435\u043b\u043e\xbb 88','Quote "abc" and /x','\xe9 e\u0301 \r\n line 2','a\\b\\u0410','\U0001f9ea \u6f22\u5b57 \t','one\x01two','Price $14/day']:
        for asc in True,False:
            r=json.dumps(make(s),ensure_ascii=asc)
            for raw in [r,r.replace('/','\\/').replace('Price','\\u0050rice')]:
                part=span(raw.encode(),s)
                assert raw.count(part)==1 and json.loads('"'+part+'"')==s
                passes+=1
    sample=make('one');t=json.dumps(sample)
    for raw,s in [(t,'other'),(t,'on'),(t,''),
                  (t.replace('"text": "one"','"text":"old","text":"one"'),'one'),
                  (json.dumps(dict(sample,meta='one')),'one'),(json.dumps(dict(sample,error=1)),'one'),
                  (json.dumps(dict(sample,result={'content':sample['result']['content']*2})),'one'),
                  (t[:-1],'one'),(json.dumps(dict(sample,result=dict(sample['result'],isError=True))),'one')]:
        try:span(raw.encode(),s)
        except ValueError:blocked+=1
        else:raise AssertionError((s,raw))
    assert (passes,blocked)==(32,9)

class TestWireQuote(unittest.TestCase):
    def test_preserve_single_text_result(self):
        trial()
