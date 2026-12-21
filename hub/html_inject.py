"""原型 HTML 水印注入、访客行为追踪脚本注入及离线静态资源提取。"""

import base64
import json
import re
from datetime import datetime
from html import escape

from . import config as cfg


_H2C_CACHE = None


def _get_html2canvas_js() -> str:
    global _H2C_CACHE
    if _H2C_CACHE is None:
        p = cfg.VENDOR_DIR / "html2canvas.min.js"
        _H2C_CACHE = p.read_text(encoding="utf-8").replace("</script>", "<\\/script>") if p.is_file() else ""
    return _H2C_CACHE


def inject_recipient_watermark(html_text: str, recipient: str, ver_label: str) -> str:
    caption = f"{recipient} · {cfg.local_now().strftime('%Y-%m-%d')} · {ver_label}"
    width = max(290, len(caption) * 13 + 40)
    height = max(160, width // 2)
    x, y = width // 2, height // 2
    tile = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">'
        f'<text x="{x}" y="{y}" text-anchor="middle" dominant-baseline="central" '
        f'transform="rotate(-22 {x} {y})" font-family="sans-serif" font-size="13" '
        f'fill="#244543" stroke="#fff" stroke-width="0.7" paint-order="stroke fill" opacity=".23">'
        f'{escape(caption)}</text></svg>'
    )
    asset = base64.b64encode(tile.encode("utf-8")).decode("ascii")
    layer = (
        f'<div data-hub-watermark="{escape(caption, quote=True)}" aria-hidden="true" '
        f'style="position:fixed;inset:0;pointer-events:none;z-index:2147483647;'
        f'background-image:url(data:image/svg+xml;base64,{asset})"></div>'
    )
    closing_body = re.search(r"</body\s*>(?=\s*(?:</html\s*>)?\s*$)", html_text, re.IGNORECASE)
    if closing_body:
        return html_text[:closing_body.start()] + layer + html_text[closing_body.start():]
    return html_text + layer


def inject_activity_tracker(html_text: str, code: str, track_token: str) -> str:
    """注入轻量级无侵入操作记录探针、语义页面上下文同步及客户端 SVG 快照能力。"""
    script = (
        "<script>(function(){"
        f"var u='/s/{code}/track',t={json.dumps(track_token)};"
        "var last='',lastCtx='';"
        "function send(d){if(!d||d===last)return;last=d;try{navigator.sendBeacon(u,JSON.stringify({token:t,detail:d}));}catch(e){}}"
        "function pickLabel(){"
        "var sels=['.el-dialog__wrapper:not([style*=\"display: none\"]) .el-dialog__title','.topbar-title','.page-title','h1','h2','.el-menu-item.is-active'];"
        "for(var i=0;i<sels.length;i++){var el=document.querySelector(sels[i]);if(el&&el.offsetParent!==null){var tx=(el.textContent||'').trim().replace(/\\s+/g,' ');if(tx&&tx.length<=40)return tx;}}"
        "return document.title||'当前页面';"
        "}"
        "function describeHash(){"
        "var h=location.hash||'';var lbl=pickLabel();"
        "if(h){"
        "var q=h.indexOf('?')>=0?h.slice(h.indexOf('?')+1):'';"
        "var p=new URLSearchParams(q);"
        "var parts=[];"
        "if(p.get('top'))parts.push('模块:'+p.get('top'));"
        "if(p.get('side'))parts.push('菜单:'+p.get('side'));"
        "if(p.get('detailType'))parts.push('详情:'+p.get('detailType')+(p.get('detailId')?'#'+p.get('detailId'):''));"
        "if(p.get('tab'))parts.push('页签:'+p.get('tab'));"
        "if(parts.length){lbl=parts.join(' / ');send('浏览 '+lbl);}"
        "}"
        "var ctx=h+'|'+lbl;if(ctx!==lastCtx){lastCtx=ctx;try{window.parent.postMessage({type:'hub_context',hash:h,label:lbl},'*');}catch(e){}}"
        "}"
        "window.addEventListener('hashchange',describeHash);"
        "window.addEventListener('click',function(){setTimeout(describeHash,180);},true);"
        "setTimeout(describeHash,600);"
        "function buildSelector(el){"
        "if(!el||el.nodeType!==1)return '';"
        "if(el.id)return '#'+CSS.escape(el.id);"
        "var parts=[];var cur=el;"
        "for(var d=0;cur&&cur.nodeType===1&&d<5&&cur!==document.body;d++){"
        "var tag=cur.tagName.toLowerCase();var sibs=cur.parentElement?Array.from(cur.parentElement.children).filter(function(x){return x.tagName===cur.tagName;}):[];"
        "var idx=sibs.indexOf(cur)+1;"
        "parts.unshift(sibs.length>1?(tag+':nth-of-type('+idx+')'):tag);"
        "if(cur.parentElement&&cur.parentElement.id){parts.unshift('#'+CSS.escape(cur.parentElement.id));break;}"
        "cur=cur.parentElement;"
        "}"
        "return parts.join('>');"
        "}"
        "function boxFromAnchor(an){"
        "if(!an||!an.sel)return null;"
        "var el=null;try{el=document.querySelector(an.sel);}catch(e){return null;}"
        "if(!el||el.offsetParent===null)return null;"
        "var r=el.getBoundingClientRect(),vw=window.innerWidth||1,vh=window.innerHeight||1;"
        "if(r.width<=0||r.height<=0)return null;"
        "var nx=((r.left+an.rx*r.width)/vw)*100,ny=((r.top+an.ry*r.height)/vh)*100;"
        "var out={x:Number(nx.toFixed(2)),y:Number(ny.toFixed(2))};"
        "if(an.rw!==undefined){out.w=Number(((an.rw*r.width)/vw*100).toFixed(2));out.h=Number(((an.rh*r.height)/vh*100).toFixed(2));}"
        "return out;"
        "}"
        "window.addEventListener('message',function(ev){"
        "var d=ev.data||{};"
        "if(d.type==='hub_goto_hash'&&d.hash){location.hash=d.hash;setTimeout(describeHash,150);}"
        "if(d.type==='hub_anchor_req'&&d.reqId){"
        "var vw=window.innerWidth||1,vh=window.innerHeight||1;"
        "var px=((d.cx||0)/100)*vw,py=((d.cy||0)/100)*vh;"
        "var el=document.elementFromPoint(px,py);"
        "while(el&&el.hasAttribute&&el.hasAttribute('data-hub-watermark'))el=el.parentElement;"
        "var anchor=null;"
        "if(el){var sel=buildSelector(el),r=el.getBoundingClientRect();"
        "if(sel&&r.width>0&&r.height>0){anchor={sel:sel,rx:((d.x/100)*vw-r.left)/r.width,ry:((d.y/100)*vh-r.top)/r.height};"
        "if(d.w!==undefined){anchor.rw=((d.w/100)*vw)/r.width;anchor.rh=((d.h/100)*vh)/r.height;}}}"
        "try{window.parent.postMessage({type:'hub_anchor_res',reqId:d.reqId,anchor:anchor},'*');}catch(e){}"
        "}"
        "if(d.type==='hub_resolve_anchors'&&Array.isArray(d.items)){"
        "var res={};d.items.forEach(function(it){var b=boxFromAnchor(it.anchor);if(b)res[it.id]=b;});"
        "try{window.parent.postMessage({type:'hub_anchors_resolved',map:res},'*');}catch(e){}"
        "}"
        "if(d.type==='hub_snap_req'&&d.reqId){"
        "var reply=function(url){try{window.parent.postMessage({type:'hub_snap_res',reqId:d.reqId,dataUrl:url||''},'*');}catch(e){}};"
        "var fallbackSvgSnap=function(){"
        "var fbMarks=[];"
        "try{"
        "var w=window.innerWidth||document.documentElement.clientWidth||1280,h=window.innerHeight||document.documentElement.clientHeight||800,dpr=Math.min(window.devicePixelRatio||1,2);"
        "var markFb=function(el,prefix){var id=el.getAttribute('data-hub-fb-id');if(!id){id=prefix+'_'+(fbMarks.length+1);el.setAttribute('data-hub-fb-id',id);fbMarks.push(el);}return id;};"
        "var scrolls=[],vals=[],canvases=[],fixedIds={};"
        "Array.from(document.querySelectorAll('*')).forEach(function(el){"
        "var pos='';try{pos=window.getComputedStyle(el).position;}catch(e){}"
        "if(pos==='fixed'||pos==='sticky')fixedIds[markFb(el,'fx')]=true;"
        "if(el!==document.documentElement&&el!==document.body&&(el.scrollTop>0||el.scrollLeft>0))scrolls.push([markFb(el,'sc'),el.scrollLeft,el.scrollTop]);"
        "if((el.tagName==='INPUT'||el.tagName==='TEXTAREA')&&el.value)vals.push([markFb(el,'vl'),el.value,el.tagName]);"
        "if(el.tagName==='CANVAS'){try{canvases.push([markFb(el,'cv'),el.toDataURL('image/png'),el.width,el.height]);}catch(e){}}"
        "});"
        "var wx=window.scrollX||document.documentElement.scrollLeft||0,wy=window.scrollY||document.documentElement.scrollTop||0;"
        "var clone=document.documentElement.cloneNode(true);"
        "fbMarks.forEach(function(el){try{el.removeAttribute('data-hub-fb-id');}catch(e){}});"
        "var findFb=function(id){return clone.querySelector('[data-hub-fb-id=\"'+id+'\"]');};"
        "var shiftEl=function(ce,dx,dy){"
        "if(!ce||!ce.style)return;"
        "var prev=ce.style.transform||'';"
        "ce.style.transform='translate('+dx+'px,'+dy+'px)'+(prev?' '+prev:'');"
        "};"
        "canvases.forEach(function(c){"
        "var ce=findFb(c[0]);"
        "if(ce&&ce.parentNode){var im=document.createElement('img');im.src=c[1];im.className=ce.className||'';im.style.cssText=ce.style.cssText||'';if(!im.style.width&&c[2])im.style.width=c[2]+'px';if(!im.style.height&&c[3])im.style.height=c[3]+'px';ce.parentNode.replaceChild(im,ce);}"
        "});"
        "vals.forEach(function(v){var ce=findFb(v[0]);if(ce){if(v[2]==='TEXTAREA')ce.textContent=v[1];else ce.setAttribute('value',v[1]);}});"
        "scrolls.forEach(function(s){"
        "var ce=findFb(s[0]);if(!ce)return;ce.style.overflow='hidden';"
        "for(var k=0;k<ce.children.length;k++){"
        "var ch=ce.children[k];var fid=ch.getAttribute?ch.getAttribute('data-hub-fb-id'):'';"
        "if(fid&&fixedIds[fid])continue;"
        "shiftEl(ch,-s[1],-s[2]);"
        "}"
        "});"
        "if(wx>0||wy>0){"
        "var cb=clone.querySelector('body');if(cb){cb.style.overflow='hidden';for(var b=0;b<cb.children.length;b++){var bch=cb.children[b];var bfid=bch.getAttribute?bch.getAttribute('data-hub-fb-id'):'';if(bfid&&fixedIds[bfid])continue;shiftEl(bch,-wx,-wy);}}"
        "}"
        "clone.querySelectorAll('script').forEach(function(s){s.remove();});"
        "clone.setAttribute('xmlns','http://www.w3.org/1999/xhtml');"
        "var ser=new XMLSerializer().serializeToString(clone);"
        "var svgStr='<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"'+w+'\" height=\"'+h+'\"><foreignObject width=\"100%\" height=\"100%\">'+ser+'</foreignObject></svg>';"
        "var img=new Image();"
        "img.onload=function(){try{var cv=document.createElement('canvas');cv.width=Math.round(w*dpr);cv.height=Math.round(h*dpr);var cx=cv.getContext('2d');cx.fillStyle='#FFFFFF';cx.fillRect(0,0,cv.width,cv.height);cx.scale(dpr,dpr);cx.drawImage(img,0,0,w,h);reply(cv.toDataURL('image/jpeg',0.92));}catch(e){reply('');}};"
        "img.onerror=function(){reply('');};"
        "img.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(svgStr);"
        "}catch(e){fbMarks.forEach(function(el){try{el.removeAttribute('data-hub-fb-id');}catch(err){}});reply('');}"
        "};"
        "if(typeof window.html2canvas==='function'){"
        "var snapMarks=[];"
        "try{"
        "var markEl=function(el,prefix){var id=el.getAttribute('data-hub-snap-id');if(!id){id=prefix+'_'+(snapMarks.length+1);el.setAttribute('data-hub-snap-id',id);snapMarks.push(el);}return id;};"
        "var scrolls=[],vals=[],fixedEls=[];"
        "Array.from(document.querySelectorAll('*')).forEach(function(el){"
        "var pos='';try{pos=window.getComputedStyle(el).position;}catch(e){}"
        "if(pos==='fixed'){fixedEls.push([markEl(el,'f'),el.getBoundingClientRect()]);}"
        "if(el!==document.documentElement&&el!==document.body&&(el.scrollTop>0||el.scrollLeft>0)){scrolls.push([markEl(el,'s'),el.scrollLeft,el.scrollTop]);}"
        "if((el.tagName==='INPUT'||el.tagName==='TEXTAREA')&&el.value){vals.push([markEl(el,'v'),el.value,el.tagName]);}"
        "});"
        "var wx=window.scrollX||document.documentElement.scrollLeft||0,wy=window.scrollY||document.documentElement.scrollTop||0;"
        "var vw=window.innerWidth||document.documentElement.clientWidth||1280,vh=window.innerHeight||document.documentElement.clientHeight||800;"
        "var cleanupMarks=function(){snapMarks.forEach(function(el){try{el.removeAttribute('data-hub-snap-id');}catch(e){}});};"
        "window.html2canvas(document.body,{"
        "useCORS:true,allowTaint:false,backgroundColor:'#FFFFFF',logging:false,"
        "ignoreElements:function(el){return el.tagName==='SCRIPT'||el.tagName==='NOSCRIPT';},"
        "scale:Math.min(window.devicePixelRatio||1,2),"
        "x:wx,y:wy,width:vw,height:vh,"
        "windowWidth:vw,windowHeight:vh,"
        "onclone:function(clonedDoc){"
        "var findC=function(id){return clonedDoc.querySelector('[data-hub-snap-id=\"'+id+'\"]');};"
        "vals.forEach(function(v){var ce=findC(v[0]);if(ce){if(v[2]==='TEXTAREA')ce.textContent=v[1];else ce.value=v[1];}});"
        "scrolls.forEach(function(s){"
        "var ce=findC(s[0]);if(!ce)return;"
        "ce.scrollLeft=s[1];ce.scrollTop=s[2];"
        "if((s[2]>0&&Math.abs(ce.scrollTop-s[2])>2)||(s[1]>0&&Math.abs(ce.scrollLeft-s[1])>2)){"
        "ce.scrollLeft=0;ce.scrollTop=0;ce.style.overflow='hidden';"
        "var wrap=clonedDoc.createElement('div');"
        "wrap.style.cssText='margin-left:'+(-s[1])+'px;margin-top:'+(-s[2])+'px;';"
        "while(ce.firstChild){wrap.appendChild(ce.firstChild);}"
        "ce.appendChild(wrap);"
        "}"
        "});"
        "if(wx>0||wy>0){"
        "fixedEls.forEach(function(fe){"
        "var ce=findC(fe[0]),rect=fe[1];if(!ce||!ce.style||!rect)return;"
        "ce.style.position='fixed';ce.style.left=rect.left+'px';ce.style.top=rect.top+'px';ce.style.right='auto';ce.style.bottom='auto';ce.style.width=rect.width+'px';ce.style.height=rect.height+'px';"
        "});"
        "}"
        "}"
        "}).then(function(cv){cleanupMarks();try{var out=cv.toDataURL('image/jpeg',0.92);if(out)reply(out);else fallbackSvgSnap();}catch(e){fallbackSvgSnap();}}).catch(function(err){cleanupMarks();try{console.warn('[hub] html2canvas fallback:',err);}catch(e){}fallbackSvgSnap();});"
        "}catch(e){snapMarks.forEach(function(el){try{el.removeAttribute('data-hub-snap-id');}catch(err){}});fallbackSvgSnap();}"
        "}else{fallbackSvgSnap();}"
        "}"
        "});"
        "})();</script>"
    )
    h2c = _get_html2canvas_js()
    if h2c:
        script = f"<script>{h2c}</script>\n" + script
    closing = "</body>"
    idx = html_text.rfind(closing)
    if idx != -1:
        return html_text[:idx] + script + html_text[idx:]
    return html_text + script


def parse_vendor_asset(filename: str):
    """读取随项目分发的管理后台静态资源。"""
    content_types = {
        "element-icons.css": "text/css; charset=utf-8",
        "libs.js": "application/javascript; charset=utf-8",
    }
    content_type = content_types.get(filename)
    if content_type:
        asset = cfg.VENDOR_DIR / filename
        if asset.is_file():
            return asset.read_text(encoding="utf-8"), content_type
    return None, None
