"""PDF-only summaries preserve full Word/HTML evidence and certificates."""
from copy import deepcopy

import pytest

from vstacklens.reports.document_pdf import pdf_payload


def table(statuses,dates=None):
    dates=dates or ['永久授权' if status=='正常' else '资料不足' for status in statuses]
    return {'id':'license-expiry','title':'授权到期核验','kind':'table','role':'certificate-evidence',
        'headers':['对象','到期日期','剩余天数','状态'],'weights':[2,1,1,1],'notes':[],'total':len(statuses),
        'rows':[{'id':str(i),'name':f'object-{i}','cells':[f'object-{i}',date,'不限期' if date=='永久授权' else '资料不足',status]}
                for i,(status,date) in enumerate(zip(statuses,dates))]}


def convert(licenses):
    certificate={'id':'certificate-details','kind':'table','role':'certificate-evidence','rows':[
        {'id':'cert','name':'certificate','cells':['certificate','2028-01-01','100 天','正常']}],'notes':[]}
    source={'sections':[{'kind':'environment','groups':[{'id':'security-certificates','title':'安全与证书','blocks':[licenses,certificate]}],
        'blocks':[licenses,certificate]}],'appendices':[{'id':'original-appendix','letter':'A'}]}
    before=deepcopy(source)
    result=pdf_payload(source)
    assert source==before
    nodes=result['sections'][0]['groups'][-1]['blocks']
    actual=next(node for node in nodes if node['id']=='certificate-details')
    assert [[cell.replace('\u200b','') for cell in row['cells']] for row in actual['rows']]==[row['cells'] for row in certificate['rows']]
    return nodes


@pytest.mark.parametrize('status,expected',[('正常','授权到期：6 个对象均为永久授权。'),
    ('资料不足','授权到期：6 个对象资料不足。'),('已过期','授权到期：6 个对象已过期。'),
    ('即将过期','授权到期：6 个对象即将过期。')])
def test_uniform_status_uses_one_sentence_without_license_table(status,expected):
    nodes=convert(table([status]*6))
    assert not [node for node in nodes if node.get('id')=='license-expiry']
    assert [node['text'] for node in nodes if node['kind']=='paragraph']==[expected]


def test_normal_dated_and_perpetual_mixture_is_not_called_all_perpetual():
    nodes=convert(table(['正常']*2,['永久授权','2028-01-01']))
    assert nodes[-1]['text']=='授权到期：2 个对象均正常。'


def test_mixed_status_caps_only_non_normal_rows_and_references_the_existing_body_table():
    licenses=table(['正常','资料不足','已过期','即将过期','资料不足','已过期','资料不足','正常'])
    nodes=convert(licenses)
    summary=[node['text'] for node in nodes if node['kind']=='paragraph']
    assert summary==['授权到期：2 个对象正常。','其余 1 个见 Word / HTML 报告“授权到期核验”表。']
    selected=next(node for node in nodes if node.get('id')=='license-expiry')
    assert len(selected['rows'])==5
    assert [[cell.replace('\u200b','') for cell in row['cells']] for row in selected['rows']]==[row['cells'] for row in licenses['rows'][1:6]]
    assert all(row['cells'][-1]!='正常' for row in selected['rows'])
    assert '附录' not in ''.join(summary)
    assert len(licenses['rows'])==8  # The shared full table is unchanged.


def test_mixed_non_normal_states_without_normal_objects_does_not_invent_a_normal_count():
    nodes=convert(table(['已过期','资料不足']))
    assert not [node for node in nodes if node['kind']=='paragraph']
    assert len(nodes[-1]['rows'])==2
