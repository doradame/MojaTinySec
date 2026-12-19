document.addEventListener("DOMContentLoaded", () => {
  "use strict";
  const root = document.getElementById("traffic-map");
  const find = selector => root.querySelector(selector);
  let {probes, rows, days, manage, addresses, anchors, hubs, legacy, truncated, activity, span} = JSON.parse(root.dataset.traffic);
  const language = document.documentElement.lang;
  const t = (en, it) => language === "it" ? it : en;
  const number = new Intl.NumberFormat(language).format;
  const compact = new Intl.NumberFormat(language, {notation: "compact", maximumFractionDigits: 1}).format;
  const stage = find(".flow-stage"), svg = find("svg"), land = find(".flow-land");
  const lines = find(".flow-lines"), labels = find(".flow-labels");
  const list = find(".flow-list"), detail = find(".flow-detail"), tip = find(".flow-tip");
  const probe = find("#flow-probe"), limit = find("#flow-limit"), search = find("#flow-search");
  const directions = root.querySelectorAll("[data-dir]");
  const colors = {in: "#ffb271", out: "#62d9fc"};
  const normalize = value => value.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
  const clamp = (n, low, high) => Math.max(low, Math.min(high, n));
  const names = Object.keys(probes);
  if (names.length > 1) probe.add(new Option(t("All probes", "Tutte le sonde"), ""));
  for (const name of names) probe.add(new Option(name, name));
  const saved = history.state?.endpoints || {};
  if (names.includes(saved.probe)) probe.value = saved.probe;
  if (["0", "10", "25"].includes(saved.limit)) limit.value = saved.limit;
  const mask = find("#flow-mask");
  let masked = false;
  try { masked = sessionStorage.getItem("fleet.hideIPs")==="1"; } catch { /* No browser storage. */ }
  const aliases = new Map();
  let sequence = 0;
  function alias(ip) {
    if (!aliases.has(ip)) aliases.set(ip, ++sequence);
    return t("Peer","Nodo")+" "+String(aliases.get(ip)).padStart(2,"0");
  }
  function showMask() {
    mask.setAttribute("aria-pressed",String(masked));
    mask.textContent=masked?t("Show IPs","Mostra IP"):t("Hide IPs","Nascondi IP");
    if (masked) search.value="";
    tip.hidden=true;
    tip.textContent="";
  }
  search.value = saved.query || "";
  showMask();
  let direction = ["in", "out"].includes(saved.direction) ? saved.direction : "both";
  let selected = saved.selected || "";
  let zoom = saved.zoom || 1, cx = saved.cx ?? 540, cy = saved.cy ?? 222.5;
  let width, height, base, scale, left, top;
  let panned = zoom > 1, fit = saved.fit ?? !saved.zoom;
  let filtered = [], visible = [], activeHubs = new Map();
  const context = document.createElement("canvas").getContext("2d");
  context.font = "600 12px system-ui, sans-serif";

  function remember() {
    history.replaceState({...history.state, endpoints: {direction, selected:masked?"":selected, zoom, cx, cy,
      animate, fit, aggregates: aggregates.checked, protocol: protocol.value, probe: probe.value, limit: limit.value, query: masked?"":search.value}}, "");
  }

  function node(parent, tag, text = "") {
    const item = document.createElement(tag);
    item.textContent = text;
    parent.append(item);
    return item;
  }

  function shape(parent, tag, attrs) {
    const item = document.createElementNS(svg.namespaceURI, tag);
    for (const [key, value] of Object.entries(attrs)) item.setAttribute(key, value);
    parent.append(item);
    return item;
  }

  const protocol = find("#flow-protocol");
  if (["tcp","udp"].includes(saved.protocol)) protocol.value = saved.protocol;
  const byISO = new Map(Array.from(land.children, path => [path.dataset.iso,path.dataset.name]));
  const country = iso => byISO.get(iso) || (iso === "-" ? t("Unlocated","Non localizzato") : iso);
  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)");
  const hubKey = name => "probe/" + name;
  const title = e => e.aggregate ? country(e.code) : (masked ? alias(e.ip) : e.ip.includes(":") ? "[" + e.ip + "]" : e.ip) + (e.way === "out" ? ":" + e.port : "");
  const describe = e => e.aggregate ? t("Country total","Totale paese") : e.proto.toUpperCase() + (e.way === "in" ? " → :" + e.port : "");
  const stamp = seconds => new Date(seconds*1000).toISOString().slice(0,16).replace("T"," ") + " UTC";
  const sum = entries => entries.reduce((acc,r) => acc + r.count, 0);
  const buildRoutes = () => rows.map(([name,way,ip,proto,port,count,last,iso,service,process]) => {
    const [point,network,asn,anycast] = addresses[ip];
    const city = point?.[2] || "";
    const code = point?.[3] || iso;
    const id = [way,ip,proto,port].join("/");
    const terms = normalize([name,ip,ip+":"+port,proto,port,city,country(code),network,asn ? "AS"+asn : "",service,process].join(" "));
    return {name,way,ip,proto,port,count,last,code,service,process,point,network,asn,anycast,city,id,terms};
  });
  const motion = find("[data-motion]");
  let animate = saved.animate ?? !reduceMotion.matches;
  let points = new Map(), highlighted = "";
  const legacyBox = find(".flow-legacy");
  const aggregates = find("#flow-aggregates");
  aggregates.checked = saved.aggregates !== false;
  const buildCountries = () => legacy.map(([name,code,count])=>({
    name, code, count, way:"in", aggregate:true, id:"country/"+code,
    point:anchors[code], terms:normalize(name+" "+country(code))
  }));

  let routes=buildRoutes(), countries=buildCountries();
  mask.onclick=()=>{
    masked=!masked;
    try { sessionStorage.setItem("fleet.hideIPs",masked?"1":"0"); } catch { /* Tab storage unavailable. */ }
    showMask();
    update();
  };

  // Keep the most active entries, reserving room for both directions and
  // explicit source IPs even if the historical country totals dwarf them.
  function ranked(entries, n) {
    if (entries.length<=n) return entries;
    const take = new Set();
    for (const kind of ["in","out","country"]) {
      const group=entries.filter(e=>(e.aggregate?"country":e.way)===kind);
      for (const e of group.slice(0,Math.floor(n/3))) take.add(e);
    }
    for (const e of entries) {
      if (take.size>=n) break;
      if (!e.aggregate) take.add(e);
    }
    for (const e of entries) {
      if (take.size>=n) break;
      take.add(e);
    }
    return entries.filter(e=>take.has(e));
  }

  function frame() {
    const coords=[...activeHubs.values(),...visible.map(e=>e.point)].filter(Boolean);
    if (!coords.length) {zoom=1;return;}
    const xs=coords.map(p=>p[0]),ys=coords.map(p=>p[1]);
    const dx=Math.max(...xs)-Math.min(...xs),dy=Math.max(...ys)-Math.min(...ys);
    cx=Math.min(...xs)+dx/2;
    cy=Math.min(...ys)+dy/2;
    zoom=clamp(.65*Math.min(width/(base*dx),height/(base*dy)),1,selected?18:8);
    if (zoom>1) cy-=height*.045/(base*zoom);
    panned=false;
  }

  function totals() {
    const query = normalize(search.value.trim());
    const code = query.toUpperCase();
    const matchesFilter = r => (!probe.value || r.name===probe.value) &&
      (!protocol.value || r.proto===protocol.value) &&
      (byISO.has(code) ? r.code===code : query.split(/\s+/).every(word=>r.terms.includes(word)));
    const historic = countries.filter(matchesFilter);
    const observed = {in:false,out:false};
    for (const [source,stamp,inbound,outbound] of activity.hours) {
      if ((probe.value && source!==probe.value) || (span && (stamp<span[0] || stamp>span[1]))) continue;
      if(inbound!=null) observed.in=true;
      if(outbound!=null) observed.out=true;
      if(observed.in && observed.out) break;
    }
    const matches = routes.filter(matchesFilter);
    if (aggregates.checked) matches.push(...historic);
    find(".flow-key").hidden = !historic.length || direction==="out";
    for (const button of directions) {
      const key = button.dataset.dir;
      button.setAttribute("aria-pressed", String(key === direction));
      const counter = button.querySelector("b");
      if (counter) {
        const volume=sum(matches.filter(r=>r.way===key));
        counter.textContent = volume || observed[key] ? number(volume) : "—";
      }
    }
    const grouped = new Map();
    for (const r of matches) {
      if (direction !== "both" && r.way !== direction) continue;
      if (!grouped.has(r.id)) grouped.set(r.id,{...r,total:0,links:[]});
      const e = grouped.get(r.id);
      e.links.push(r);
      e.total += r.count;
    }
    filtered = [...grouped.values()].sort((a,b) => b.total-a.total || a.id.localeCompare(b.id));
    if (!grouped.has(selected)) selected = "";
    visible = selected ? [grouped.get(selected)] : ranked(filtered,Number(limit.value) || 150);
    find(".flow-cols span").textContent=filtered.some(e=>e.aggregate)?t("Endpoint or country","Endpoint o paese"):"Endpoint";
    activeHubs = new Map();
    for (const e of visible) for (const r of e.links) activeHubs.set(r.name,hubs[r.name]);
    legacyBox.hidden = !historic.length || direction==="out" || !aggregates.checked;
    if (!legacyBox.hidden) {
      legacyBox.querySelector("summary").textContent = number(sum(historic)) +
        t(" inbound flows by country · no source IP"," ingressi per paese · IP sorgente assente");
      legacyBox.querySelector("div").textContent = historic.map(r =>
        country(r.code) + " → " + r.name + " · " + number(r.count)).join("    /    ");
    }
    const empty = find(".flow-empty");
    empty.hidden = !!visible.length;
    empty.textContent = routes.length || countries.length ?
      t("No routes match these filters","Nessuna rotta per questi filtri") :
      t("No endpoints for this period. Check coverage above.","Nessun endpoint nel periodo. Verifica la copertura qui sopra.");
    const notes = [visible.length + "/" + filtered.length + t(" routes"," rotte"),
      activeHubs.size===1?t("1 probe","1 sonda"):activeHubs.size+t(" probes"," sonde")];
    if (visible.length===150 && filtered.length>150) notes.push(t("Refine search to see more","Restringi la ricerca per vedere gli altri"));
    if (truncated) notes.push(t("Partial totals · 2,048 routes sampled","Totali parziali · 2.048 rotte selezionate"));
    if (visible.some(e=>e.point) || [...activeHubs.values()].some(Boolean))
      notes.push(t("Approximate IP locations · nearby points spaced apart","Posizioni IP stimate · punti vicini distanziati"));
    if (visible.length && !visible.some(e=>e.point && !e.aggregate))
      notes.push(t("Schematic · no endpoint coordinates","Schema · coordinate degli endpoint assenti"));
    find(".flow-foot").textContent = notes.join(" · ");
  }

  function link(parent, text, params, anchor="") {
    const a = node(parent,"a",text);
    a.className = "term";
    a.href = "/?" + new URLSearchParams({view:"egress",lang:language,days,...params}) + anchor;
  }

  function sidebar() {
    const scroll = list.scrollTop;
    list.replaceChildren();
    detail.replaceChildren();
    detail.hidden = !selected;
    detail.classList.toggle("single",!!selected && filtered.length===1);
    const onMap = new Set(visible);
    const ordered = [...visible.filter(e=>!e.aggregate), ...visible.filter(e=>e.aggregate),
      ...filtered.filter(e=>!onMap.has(e))];
    for (const e of ordered) {
      const button = node(list,"button");
      button.className = "flow-row";
      button.dataset.peer = e.id;
      button.dataset.flow = e.way;
      if (e.aggregate) button.dataset.aggregate = "true";
      button.setAttribute("aria-pressed", String(e.id === selected));
      const label = node(button,"span");
      node(label,"b",title(e));
      const subtitle = [describe(e),e.aggregate ? e.code : e.city || country(e.code),e.links.length > 1 ?
        e.links.length + t(" probes"," sonde") : e.name];
      node(label,"small",subtitle.join(" · "));
      const count = node(button,"span",number(e.total));
      node(count,"small",e.way === "in" ? t("In","Entrata") : t("Out","Uscita"));
      if (selected !== e.id) continue;
      const close = node(detail,"button","×");
      close.setAttribute("aria-label",t("Clear endpoint","Deseleziona endpoint"));
      close.onclick = () => select("");
      node(detail,"strong",title(e));
      if (e.aggregate) {
        node(detail,"small",t("Country total · source IP unavailable","Totale per paese · IP sorgente non disponibile"));
        for (const r of e.links) {
          const card=node(detail,"div");
          node(card,"b","→ "+r.name+" · "+number(r.count));
        }
        continue;
      }
      node(detail,"small",[e.city,country(e.code),e.network,e.asn && "AS"+e.asn,e.anycast && "Anycast"].filter(Boolean).join(" · "));
      for (const r of e.links) {
        const card = node(detail,"div");
        const local = r.name + (r.way === "in" ? ":" + r.port : "");
        node(card,"b",r.way === "in" ? "→ " + local : local + " →");
        node(card,"span","  " + number(r.count) + " · " + r.proto.toUpperCase());
        node(card,"small",[r.service==="unknown" ? t("Unattributed","Non attribuito") : r.service,
          r.process,stamp(r.last)].filter(Boolean).join(" · "));
        if(r.way==="out") node(card,"small",r.process ?
          t("Executable at the last observation","Eseguibile all’ultima osservazione") :
          t("Executable unavailable · no verified socket match or reporting off",
            "Eseguibile assente · socket non verificato o rilevamento disattivato"));
        else node(card,"small",t("Public source · destination port on probe","Sorgente pubblica · porta di arrivo sulla sonda"));
        if (masked) {
          node(card,"small",t("Show IPs to investigate or manage blocks.","Mostra gli IP per indagare o gestire i blocchi."));
          continue;
        }
        const peer = {probe:r.name,destination:r.ip};
        if (r.way === "out") link(card,t("Details","Dettagli"),{...peer,protocol:r.proto,port:r.port});
        if (manage.includes(r.name)) {
          link(card,t("IP blocks","Blocchi IP"),peer,"#peer-blocks");
          if (/^[A-Z]{2}$/.test(r.code)) link(card,t("Blocks · ","Blocchi · ")+r.code,
            {probe:r.name,country:r.code},"#peer-blocks");
        }
      }
    }
    list.scrollTop = selected ? scroll : 0;
  }

  // Keep the geographic anchor separate from the displayed point. A tiny
  // leader connects overlapping endpoints back to their shared location.
  function layout() {
    points = new Map();
    const cells = new Set(), gap = width < 500 ? 13 : 17;
    const boxes = [];
    function put(id, geo, item, hub, index, length) {
      const gx = geo ? geo[0]*scale+left : width*(index+1)/(length+1);
      const gy = geo ? geo[1]*scale+top : height-32;
      let x = gx, y = gy;
      const cell = (x,y) => Math.round(x/gap)+","+Math.round(y/gap);
      const fits = (x,y) => {
        if (cells.has(cell(x,y))) return false;
        if (boxes.some(b=>Math.abs(x-b.x)<b.rx+(item?.aggregate?12:7) &&
          Math.abs(y-b.y)<b.ry+(item?.aggregate?9:7))) return false;
        if (gx >= 0 && gx <= width && gy >= 0 && gy <= height &&
            (x < 7 || x > width-7 || y < 9 || y > height-10)) return false;
        return true;
      };
      for (let k=1; !fits(x,y) && k<600; k++) {
        const d = gap * Math.sqrt(k)*.76;
        x = gx + Math.cos(k*2.39996)*d;
        y = gy + Math.sin(k*2.39996)*d;
      }
      for (const dx of [-.68,0,.68]) for (const dy of [-.68,0,.68]) cells.add(cell(x+dx*gap,y+dy*gap));
      boxes.push({x,y,rx:item?.aggregate?12:7,ry:item?.aggregate?9:7});
      points.set(id,{x,y,gx,gy,geo,item,hub,id});
    }
    const missing = [...activeHubs.values(),...visible.map(e=>e.point)].filter(p => !p).length;
    const schematic = missing > 0 && missing === activeHubs.size + visible.length;
    land.style.opacity = schematic ? ".15" : "1";
    if (schematic) {
      // No IP database: use a visibly non-geographic probe-to-peer layout.
      let i = 0;
      for (const [name] of activeHubs) {
        const y = height*(++i)/(activeHubs.size+1);
        put(hubKey(name),null,null,name,0,1);
        Object.assign(points.get(hubKey(name)),{x:width*.25,y});
      }
      visible.forEach((e,j)=>{
        const id=e.id;
        put(id,null,e,"",0,1);
        Object.assign(points.get(id),{x:width*(.69+.14*(j%2)),y:height*(j+1)/(visible.length+1)});
      });
      shape(labels,"text",{x:width*.35,y:20}).textContent=t("Schematic · no coordinates","Schema · coordinate assenti");
      return;
    }
    let offset = 0;
    for (const [name,geo] of activeHubs) put(hubKey(name),geo,null,name,geo ? 0 : offset++,missing);
    for (const e of visible) put(e.id,e.point,e,"",e.point ? 0 : offset++,missing);
    if (missing) {
      shape(lines,"rect",{x:0,y:height-66,width,height:66,fill:"#0b1c20",opacity:.94});
      shape(labels,"text",{x:12,y:height-49}).textContent = t("Location unknown","Posizione sconosciuta");
    }
  }

  function arc(r, rank) {
    const incoming = r.way === "in", hub = hubKey(r.name);
    const from = points.get(incoming ? r.id : hub), to = points.get(incoming ? hub : r.id);
    const dx=to.x-from.x, dy=to.y-from.y, distance=Math.max(1,Math.hypot(dx,dy));
    // Fan out links that arrive at the same socket from neighbouring probes.
    const bend = Math.min(.32,90/distance) + [0,-1,1,-2,2][rank%5]*Math.min(.15,40/distance);
    const mx = (from.x+to.x)/2 + dy*bend, my = (from.y+to.y)/2 - dx*bend;
    const d = "M"+from.x+","+from.y+" Q"+mx+","+my+" "+to.x+","+to.y;
    const color = colors[r.way];
    const group = shape(lines,"g",{"data-peer":r.id,"data-hub":r.name,"data-way":r.way,
      "data-from":from.id,"data-to":to.id});
    const stroke = Math.min(3,1+.48*Math.log10(r.count));
    if (r.aggregate) group.dataset.aggregate="true";
    shape(group,"path",{d,fill:"none",stroke:color,"stroke-width":stroke,
      "stroke-dasharray":r.aggregate?"5 5":"none",opacity:r.aggregate ? .7 : .82});
    const angle=Math.atan2(to.y-my,to.x-mx), gap=to.hub?8:5;
    const x=to.x-gap*Math.cos(angle), y=to.y-gap*Math.sin(angle);
    const size = clamp((distance-gap-4)/13,.52,1);
    shape(group,"path",{d:"M0,0 -10,-4 -7,0 -10,4Z",fill:color,
      transform:"translate("+x+" "+y+") rotate("+(angle*180/Math.PI)+") scale("+size+")"});
    // Keep direction legible when arrowheads converge at a busy probe.
    if (distance>92 && (incoming || selected)) {
      const midX=(from.x+2*mx+to.x)/4, midY=(from.y+2*my+to.y)/4;
      shape(group,"path",{d:"M6,0 -5,-4 -3,0 -5,4Z",fill:color,stroke:"#091f22","stroke-width":.8,
        transform:"translate("+midX+" "+midY+") rotate("+(Math.atan2(dy,dx)*180/Math.PI)+")"});
    }
    if (!r.aggregate && animate && visible.length<=60 && distance>35) {
      const dot=shape(group,"circle",{r:2.4,fill:"#fff",stroke:color,"stroke-width":1.6,"pointer-events":"none"});
      shape(dot,"animateMotion",{path:d,dur:clamp(distance/92,2.2,6)+"s",repeatCount:"indefinite",
        begin:"-"+(r.port%13/4)+"s"});
    }
  }

  function annotate() {
    const controls = find(".flow-zoom");
    const occupied = [[0,0,controls.offsetWidth+20,controls.offsetHeight+18],
      [width-90,height-28,width,height]];
    occupied.push([width-58,0,width,52]);
    const drawn = [...points.values()].filter(p=>p.x>=0&&p.x<=width&&p.y>=0&&p.y<=height);
    for (const {x,y,gx,gy,geo,item} of drawn) {
      occupied.push(item?.aggregate ? [x-13,y-9,x+13,y+9] : [x-6,y-6,x+6,y+6]);
      if (geo && Math.hypot(x-gx,y-gy)>10) shape(lines,"line",{x1:gx,y1:gy,x2:x,y2:y,
        stroke:"#c4d6db","stroke-dasharray":"2 3",opacity:.38,"pointer-events":"none"});
    }
    let budget = Math.min(40,Math.floor(width/145*Math.pow(zoom,.65))+1);
    for (const {x,y,item,hub,id} of drawn) {
      const group = shape(labels,"g",{"data-peer":id});
      const color = hub ? "#99f2ce" : colors[item.way];
      if (item?.aggregate) {
        group.dataset.aggregate="true";
        shape(group,"rect",{x:x-11,y:y-8,width:22,height:16,rx:4,fill:"#342922",stroke:color});
        shape(group,"text",{x,y:y+3.5,"text-anchor":"middle",class:"flow-iso"}).textContent=item.code;
        if (!selected) continue;
      } else {
        shape(group,"circle",{cx:x,cy:y,r:hub?10:7,fill:color,opacity:.16});
        shape(group,"circle",{cx:x,cy:y,r:hub?5.8:4.2,fill:color,stroke:"#061719","stroke-width":1.4});
        if (hub) shape(group,"circle",{cx:x,cy:y,r:8,fill:"none",stroke:color,opacity:.8});
      }
      if (!hub && budget<=0 && !selected) continue;
      let text = hub || title(item);
      if (!hub && (zoom>=3 || selected)) text += " · "+compact(item.total);
      const w=context.measureText(text).width+11;
      const offsets=[[12,-10],[-w-12,-10],[12,10],[-w-12,10],[-w/2,-24],[-w/2,24],[12,-28],[-w-12,28]];
      if (hub || selected) offsets.push([15,40],[-w-15,-40],[-w/2,-56],[-w/2,56]);
      for (const [ox,oy] of offsets) {
        const a=x+ox,b=y+oy-9;
        if (a<2 || a+w>width-3 || b<3 || b+19>height-2) continue;
        if (occupied.some(([l,u,r,v])=>a<r && a+w>l && b<v && b+19>u)) continue;
        occupied.push([a,b,a+w,b+19]);
        if (Math.abs(oy)>22) shape(group,"line",{x1:x,y1:y,x2:clamp(x,a+3,a+w-3),y2:b+9,stroke:color,opacity:.65});
        shape(group,"rect",{x:a,y:b,width:w,height:19,rx:5,fill:hub?"#133e36":"#0b2028",opacity:.94});
        shape(group,"text",{x:a+5,y:b+14,class:hub?"flow-hub":""}).textContent=text;
        if (!hub) budget--;
        break;
      }
    }
  }

  function draw() {
    if(!root.isConnected) return;
    width=svg.clientWidth;
    height=svg.clientHeight;
    if (!width || !height) return;
    base=Math.min(width/1080,height/445);
    if (fit) frame();
    scale=zoom*base;
    if (zoom===1) panned=false;
    const halfX=zoom===1?540:0;
    const halfY=zoom===1?222.5:0;
    cx=clamp(cx,halfX,1080-halfX);
    cy=clamp(cy,halfY,445-halfY);
    left=width/2-cx*scale;
    top=height/2-cy*scale;
    svg.setAttribute("viewBox",[0,0,width,height].join(" "));
    land.setAttribute("transform","translate("+left+" "+top+") scale("+scale+")");
    lines.replaceChildren();
    labels.replaceChildren();
    highlighted="";
    tip.hidden=true;
    layout();
    for (const e of [...visible].reverse()) e.links.forEach(arc);
    annotate();
    find("[data-zoom=reset]").textContent=Number(zoom.toFixed(1))+"×";
    find("[data-zoom=in]").disabled=zoom>=24;
    find("[data-zoom=out]").disabled=zoom<=1;
    motion.textContent=animate?"Ⅱ":"▶";
    motion.setAttribute("aria-pressed",String(animate));
  }

  function update() {
    if(chartProbe!==probe.value) chart();
    totals();
    sidebar();
    draw();
    remember();
  }

  function select(id) {
    if (id.startsWith("probe/")) {
      probe.value=probe.value===id.slice(6) && names.length>1 ? "" : id.slice(6);
      id="";
    }
    selected=selected===id?"":id;
    zoom=1;
    fit=true;
    update();
    const row=list.querySelector('[aria-pressed=true]');
    if (row) {
      const offset=row.getBoundingClientRect().top-list.getBoundingClientRect().top;
      if (offset<0 || offset+row.offsetHeight>list.clientHeight) list.scrollTop+=offset;
    }
  }
  function changeZoom(factor, x, y) {
    fit=false;
    const next = clamp(zoom * factor, 1, 24);
    if (x === undefined) {
      // Start button/keyboard zoom at the probe, keeping nearby routes visible.
      if (next > zoom && activeHubs.size > 0 && !selected && !panned) {
        const coords = [...activeHubs.values()].filter(Boolean);
        if (coords.length) {
          cx = coords.reduce((s,p)=>s+p[0],0)/coords.length;
          cy = coords.reduce((s,p)=>s+p[1],0)/coords.length;
        }
      }
      x = width / 2;
      y = height / 2;
    }
    else panned = true;
    cx += (x - width / 2) * (1 / scale - 1 / (base * next));
    cy += (y - height / 2) * (1 / scale - 1 / (base * next));
    zoom = next;
    draw();
  }

  for (const button of directions) button.onclick = () => {
    direction = button.dataset.dir;
    fit=true;
    if (selected) zoom = 1;
    selected = "";
    update();
  };
  for (const input of [probe, limit, search, protocol, aggregates]) {
    input.addEventListener("input", event => {
      event.stopPropagation();
      fit=true;
      selected = "";
      update();
    });
    input.addEventListener("change", event => event.stopPropagation());
  }
  list.onclick = event => {
    const row = event.target.closest("[data-peer]");
    if (row) select(row.dataset.peer);
  };
  find(".flow-zoom").onclick = event => {
    if (event.target.hasAttribute("data-fit")) {
      fit=true;
      draw();
      remember();
      return;
    }
    if (event.target === motion) {
      animate = !animate;
      draw();
      remember();
      return;
    }
    const action = event.target.dataset.zoom;
    if (action === "reset") zoom = 1;
    changeZoom(action === "in" ? 1.6 : action === "out" ? 1/1.6 : 1);
    remember();
  };
  stage.onkeydown = event => {
    if (event.target !== stage) return;
    if (event.key.startsWith("Arrow")) {panned = true;fit=false;}
    switch (event.key) {
      case "+": case "=": changeZoom(1.6); break;
      case "-": changeZoom(1/1.6); break;
      case "ArrowUp": cy -= 60/scale; break;
      case "ArrowDown": cy += 60/scale; break;
      case "ArrowLeft": cx -= 60/scale; break;
      case "ArrowRight": cx += 60/scale; break;
      case "Home": fit=false;zoom = 1; break;
      case "Escape": select(""); break;
      default: return;
    }
    event.preventDefault();
    draw();
    remember();
  };
  let persist;
  svg.addEventListener("wheel", event => {
    if (event.ctrlKey || event.metaKey) return;
    if (zoom === 1 && event.deltaY > 0) return;
    if (document.activeElement !== stage && !root.classList.contains("expanded") && !event.shiftKey) return;
    event.preventDefault();
    const box = svg.getBoundingClientRect();
    changeZoom(Math.exp(clamp(-event.deltaY * .002, -.6, .6)), event.clientX-box.left, event.clientY-box.top);
    clearTimeout(persist);
    persist = setTimeout(remember, 250);
  }, {passive:false});

  function highlight(id="") {
    if (highlighted===id) return;
    highlighted=id;
    for (const g of lines.querySelectorAll("g")) {
      g.style.opacity=(!id || g.dataset.peer===id || hubKey(g.dataset.hub)===id) ? 1 : .09;
    }
    for (const el of root.querySelectorAll(".flow-row, .flow-labels g")) {
      el.classList.toggle("flow-current",el.dataset.peer===id);
    }
  }
  list.onpointerover=event=>{
    const id=event.target.closest("[data-peer]")?.dataset.peer;
    highlight(points.has(id)?id:"");
  };
  list.onpointerleave=()=>highlight();
  const pointers = new Map();
  let dragged = false, tapped, start;
  svg.onpointerdown = event => {
    if (event.button !== 0) return;
    stage.focus({preventScroll:true});
    svg.dataset.moving = "";
    svg.setPointerCapture(event.pointerId);
    start = {x:event.clientX, y:event.clientY};
    pointers.set(event.pointerId, start);
    dragged = pointers.size > 1;
    tapped = event.target.closest("[data-peer]")?.dataset.peer;
    tip.hidden = true;
  };
  svg.onpointermove = event => {
    const previous = pointers.get(event.pointerId);
    if (!previous) {
      const hit = event.target.closest("[data-peer]");
      const point = points.get(hit?.dataset.peer);
      highlight(point?.id);
      tip.hidden = !point;
      if (!point) return;
      const e = point.item;
      tip.textContent = point.hub ? [point.hub,point.geo?.[2],country(probes[point.hub])].filter(Boolean).join(" · ") :
        title(e)+" · "+describe(e)+(e.aggregate?"":"\n"+[e.city,country(e.code),e.network].filter(Boolean).join(" · "))+
        "\n"+e.links.map(r=> (e.way==="out"?r.name+" →":"→ "+r.name)+"  "+number(r.count)).join("   ");
      const box = svg.getBoundingClientRect();
      tip.style.left = clamp(event.clientX-box.left+12, 4, width-tip.offsetWidth-4) + "px";
      tip.style.top = clamp(event.clientY-box.top+12, 4, height-tip.offsetHeight-4) + "px";
      return;
    }
    const x = event.clientX, y = event.clientY;
    if (!dragged && Math.hypot(x-start.x,y-start.y) < 4) return;
    dragged = true;
    pointers.set(event.pointerId, {x,y});
    if (pointers.size === 2) {
      const other = [...pointers.entries()].find(([id]) => id !== event.pointerId)[1];
      const ratio = Math.hypot(x-other.x,y-other.y) / Math.max(1, Math.hypot(previous.x-other.x,previous.y-other.y));
      const box = svg.getBoundingClientRect();
      changeZoom(ratio, (x+other.x)/2-box.left, (y+other.y)/2-box.top);
    } else {
      panned = true;
      fit=false;
      cx -= (x-previous.x)/scale;
      cy -= (y-previous.y)/scale;
      draw();
    }
  };
  svg.onpointerleave = () => {tip.hidden = true; highlight();};
  svg.onpointercancel = svg.onpointerup = event => {
    if (!pointers.delete(event.pointerId)) return;
    if (!pointers.size) {
      delete svg.dataset.moving;
      if (event.type === "pointerup" && !dragged && tapped) select(tapped);
      else remember();
    }
  };
  const expand = find(".flow-expand");
  expand.onclick=()=>{
    const large=root.classList.toggle("expanded");
    expand.textContent=large?"×":"↗";
    expand.title=large?t("Close","Chiudi"):t("Expand map","Espandi mappa");
    expand.setAttribute("aria-label",expand.title);
    document.body.classList.toggle("flow-expanded",large);
    fit=true;
    draw();
  };
  document.addEventListener("keydown",event=>{
    if (event.key==="Escape" && root.classList.contains("expanded")) expand.click();
  });
  const byId = id => document.getElementById(id);
  const timeline = byId("timeline");
  const graph = timeline.querySelector(".graph"), plot = graph.querySelector("svg");
  const hover = graph.querySelector("output");
  const keys = [...timeline.querySelectorAll("[data-series]")];
  const labelsFor = [t("Inbound","Ingressi"),t("Outbound","Uscite"),t("Local blocks","Blocchi locali")];
  const paint = [colors.in, colors.out, "#c8a4ff"];
  const date = new Intl.DateTimeFormat(language,{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit",hourCycle:"h23"});
  const hours = new Intl.DateTimeFormat(language,{hour:"2-digit",minute:"2-digit",hourCycle:"h23"});
  const periodName = days===1 ? "24 h" : t("7 days","7 giorni");
  byId("hourly").textContent=periodName;
  let minute=false, bins=[], leftEdge, step, cursor, drag=null, chartProbe;
  const showValue = v => v == null ? "—" : number(v);
  function timeBins() {
    const unit=minute?60:3600, count=minute?60:days*24;
    const start=(Math.floor(activity.now/unit)-count+1)*unit;
    bins=Array.from({length:count},(_,i)=>({time:start+i*unit,values:[null,null,null],coverage:[0,0],bad:0,samples:0}));
    const sources=[new Set(),new Set()];
    for (const [name,stamp,a,b,n,bad,blocks] of (minute?activity.minutes:activity.hours)) {
      if (probe.value && name!==probe.value) continue;
      const bin=bins[(stamp-start)/unit];
      if (!bin) continue;
      for (const [j,v] of [a,b,blocks].entries()) {
        if (v==null) continue;
        bin.values[j]=(bin.values[j]??0)+v;
        if (j<2) {bin.coverage[j]++;sources[j].add(name);}
      }
      bin.bad+=bad;
      if (!minute && n>0 && n<55 && bin!==bins[count-1]) bin.bad++;
      bin.samples+=n;
    }
    const total=probe.value?1:names.length;
    for(const bin of bins){
      if(bin.samples && bin.coverage[1]<total) bin.bad++;
    }
    return sources.map((set,i)=>labelsFor[i]+" "+set.size+"/"+total).join(" · ");
  }

  function chart() {
    if(!root.isConnected) return;
    chartProbe=probe.value;
    const coverage=timeBins();
    const scope=probe.value?[probe.value]:names;
    const stale=scope.filter(n=>!activity.latest[n]||activity.now-activity.latest[n]>150);
    const cover=byId("coverage");
    const samples=byId("flow-samples");
    samples.replaceChildren();
    for(const name of scope){
      const row=node(samples,"div");
      link(row,name,{probe:name});
      const latest=activity.latest[name], inbound=activity.reporting[name];
      node(row,"span",latest ? t("Last complete window · ","Ultimo intervallo completo · ")+date.format(latest*1000)
        : t("No complete windows","Nessun intervallo completo")).className=stale.includes(name)?"unknown":"";
      node(row,"span",inbound ? t("Inbound · ","Ingressi · ")+date.format(inbound*1000)
        : t("No recent inbound data","Nessun dato recente sugli ingressi"));
    }
    const partial=bins.filter(bin=>bin.bad>0).length;
    cover.textContent=(probe.value||t("All probes","Tutte le sonde"))+" · "+coverage+
      (partial?" · "+t("Partial intervals","Intervalli parziali")+" "+partial:"")+
      (stale.length?" · "+t("Stale or missing","In ritardo o assenti")+" "+stale.length:"");
    cover.classList.toggle("warn",!!(stale.length||partial));
    cover.title=scope.map(n=>n+" · "+(activity.latest[n]?date.format(activity.latest[n]*1000):"—")).join("\n");
    const spaced=minute?t("per minute","al minuto"):t("per hour","all’ora");
    const noData=!bins.some(b=>b.values[0]!=null||b.values[1]!=null);
    const hint=noData?t("No samples yet","In attesa di campioni"):
      minute?t("Map uses hourly data","Mappa su base oraria"):
        t("Select hours to filter the map","Seleziona le ore per filtrare la mappa");
    byId("hint").textContent=t("Attempts ","Tentativi ")+spaced+" · "+hint;
    byId("clear-span").hidden=!span;
    byId("minute").setAttribute("aria-pressed",String(minute));
    byId("hourly").setAttribute("aria-pressed",String(!minute));
    keys[2].hidden=minute;
    const width=Math.max(200,graph.clientWidth), h=graph.clientHeight, floor=h-24;
    const enabled=keys.map(b=>!b.hidden && b.getAttribute("aria-pressed")==="true");
    const columns=keys.map((b,j)=>{
      const values=bins.map(x=>x.values[j]);
      b.querySelector("b").textContent=values.some(v=>v!=null)?number(values.reduce((a,v)=>a+(v||0),0)):"—";
      return values;
    });
    const peak=Math.max(1,...columns.slice(0,2).flatMap((a,i)=>enabled[i]?a:[]));
    const unit=Math.max(1,10**(Math.floor(Math.log10(peak))-1));
    const max=Math.ceil(peak/unit)*unit;
    leftEdge=42;
    step=(width-leftEdge-6)/bins.length;
    plot.replaceChildren();
    hover.hidden=true;
    plot.setAttribute("viewBox","0 0 "+width+" "+h);
    const svgText=(x,y,text,align="end")=>{
      const el=shape(plot,"text",{x,y,"text-anchor":align,fill:"#96b3b0","font-size":11});el.textContent=text;
    };
    for(let i=0;i<=2;i++){
      const y=floor-(floor-10)*i/2;
      shape(plot,"line",{x1:leftEdge,y1:y,x2:width,y2:y,stroke:"#304844","stroke-dasharray":i?"3 4":"none"});
      svgText(leftEdge-9,y+4,compact(max*i/2));
    }
    const defs=shape(plot,"defs",{});
    const stripes=shape(defs,"pattern",{id:"no-samples",width:8,height:8,patternUnits:"userSpaceOnUse"});
    shape(stripes,"path",{d:"M0 8L8 0",stroke:"#53726d","stroke-opacity":.28});
    const stride=Math.ceil(bins.length/(width<520?4:9));
    const x=i=>leftEdge+step*i;
    const y=v=>floor-(floor-10)*v/max;
    bins.forEach((b,i)=>{
      if (!b.samples) shape(plot,"rect",{x:x(i),y:8,width:step,height:floor-8,fill:"url(#no-samples)"});
      if (b.bad) shape(plot,"rect",{x:x(i),y:2,width:step,height:3,fill:"#ffbd7e"});
      if(span && !minute && b.time>=span[0] && b.time<=span[1]) {
        shape(plot,"rect",{x:x(i),y:4,width:step,height:floor-4,fill:"#7ef5cc","fill-opacity":.14});
      }
      if (!(i%stride) && x(i)<width-47) {
        const label=days===7&&!minute ? date.format(b.time*1000).split(/[, ]/)[0] : hours.format(b.time*1000);
        svgText(x(i),h-5,label,"start");
      }
    });
    // Break the line on missing reports. A zero is drawn on the baseline.
    for(const j of [1,0]){
      if(!enabled[j]) continue;
      const grad=shape(defs,"linearGradient",{id:"shine"+j,x1:0,x2:0,y1:0,y2:1});
      for (const [offset,a] of [[0,.36],[1,.035]]) shape(grad,"stop",{offset,"stop-color":paint[j],"stop-opacity":a});
      let start=0, line="";
      columns[j].forEach((v,i,a)=>{
        if(v==null) return;
        if(!line){start=x(i)+1;line="M"+start+" "+y(v);}
        line+=" L"+x(i+.5)+" "+y(v);
        if(a[i+1]==null){
          const end=x(i+1)-1;
          line+=" L"+end+" "+y(v);
          shape(plot,"path",{d:line+" L"+end+" "+floor+" H"+start+" Z",fill:"url(#shine"+j+")"});
          shape(plot,"path",{d:line,fill:"none",stroke:paint[j],"stroke-width":2,"stroke-linejoin":"round"});
          line="";
        }
      });
    }
    const first=bins.findIndex(b=>b.samples);
    if(first*step>150||first<0) svgText(first<0?width/2:x(first/2),floor/2,t("No samples","Nessun campione"),"middle");
    if(enabled[2]) bins.forEach((b,i)=>{
      if(b.values[2]) shape(plot,"circle",{cx:x(i+.5),cy:floor-4,r:3.3,fill:paint[2],stroke:"#102020"});
    });
    cursor=shape(plot,"rect",{y:3,height:floor-3,fill:"#b8ffe6","fill-opacity":.13,width:0});
    graph.setAttribute("aria-valuemax",bins.length-1);
    inspectBin(bins.length-1,false);
  }

  function inspectBin(i,visible=true){
    const b=bins[i], low=drag==null?i:Math.min(drag,i), high=drag==null?i:Math.max(drag,i);
    const summary=[date.format(b.time*1000)+" – "+hours.format((b.time+(minute?60:3600))*1000),
      ...b.values.map((v,k)=>labelsFor[k]+"  "+showValue(v)+(k===2?"":"  ·  "+b.coverage[k]+"/"+(probe.value?1:names.length))).slice(0,minute?2:3)];
    if(!b.samples) summary.push(t("No traffic sample","Traffico senza campioni"));
    else if(b.bad) summary.push(t("Partial measurements","Campioni incompleti"));

    if(i===bins.length-1) summary.push(t("In progress","In corso"));
    graph.setAttribute("aria-valuenow",i);
    graph.setAttribute("aria-valuetext",summary.join(", "));
    if(!visible) return;
    cursor.setAttribute("x",leftEdge+low*step);
    cursor.setAttribute("width",(high-low+1)*step);
    hover.textContent=summary.join("\n");
    hover.hidden=false;
    const x=leftEdge+(i+.5)*step;
    hover.style.left=clamp(x+(x>graph.clientWidth/2?-hover.offsetWidth-12:12),0,graph.clientWidth-hover.offsetWidth)+"px";
  }
  function hideBin(){cursor.setAttribute("width",0);hover.hidden=true;}
  const indexAt=e=>clamp(Math.floor((e.clientX-graph.getBoundingClientRect().left-leftEdge)/step),0,bins.length-1);
  function pick(a,b){
    if(minute) return;
    const start=bins[Math.min(a,b)].time, end=bins[Math.max(a,b)].time;
    refresh([start,end]);
  }
  graph.onpointerdown=e=>{
    if(e.button!==0) return;
    e.preventDefault();
    graph.focus({preventScroll:true});
    graph.setPointerCapture(e.pointerId);
    drag=indexAt(e);inspectBin(drag);
  };
  graph.onpointermove=e=>inspectBin(indexAt(e));
  graph.onpointerup=e=>{
    const from=drag; drag=null;
    if(from!=null && !minute){hideBin();pick(from,indexAt(e));}
  };
  graph.onpointercancel=()=>{drag=null;hideBin();};
  graph.onpointerleave=e=>{if(drag==null && e.pointerType!=="touch")hideBin();};
  graph.onblur=hideBin;
  graph.onkeydown=e=>{
    const i=Number(graph.getAttribute("aria-valuenow"));
    if(e.key==="Enter")pick(i,i);
    else if(e.key==="Escape")hideBin();
    else if(e.key==="ArrowLeft"||e.key==="ArrowRight")inspectBin(clamp(i+(e.key==="ArrowRight"?1:-1),0,bins.length-1));
    else return;
    e.preventDefault();
  };
  for (const b of keys) b.onclick=()=>{
    b.setAttribute("aria-pressed",String(b.getAttribute("aria-pressed")!=="true"));chart();
  };
  byId("minute").onclick=()=>{minute=true; chart();};
  byId("hourly").onclick=()=>{minute=false; chart();};
  byId("clear-span").onclick=()=>refresh(null);

  const live=byId("live-status"), interval=byId("interval"), room=byId("room");
  let busy=false, failure="", lastSync=performance.now(), attempted=lastSync;
  const immersive=()=>document.body.classList.contains("ops-room");
  const period=()=>Number(interval.value) || (immersive()?30:0);
  const paused=()=>document.hidden || drag!=null || pointers.size ||
    document.querySelector("details[open],.filters :focus,#op-bottom :focus") ||
    (window.getSelection()?.isCollapsed===false && window.getSelection()?.toString().trim().length>0);

  function relative(delta){
    const sec=Math.max(0,Math.floor(delta));
    const s=sec<60?sec+" s":sec<3600?Math.floor(sec/60)+" min":sec<86400?Math.floor(sec/3600)+" h":Math.floor(sec/86400)+t(" d"," g");
    return s+t(" ago"," fa");
  }
  function tick(){
    if(!root.isConnected) return;
    const elapsed=(performance.now()-lastSync)/1000, delay=period();
    const status=busy?t("Updating…","Aggiorno…"):failure?failure:delay&&paused()?t("Paused","In pausa"):
      immersive()?"Live · "+period()+" s":t("Updated","Aggiornato");
    live.textContent=status+" · "+relative(elapsed);
    live.className=failure?"urgent":elapsed>Math.max(delay*2,120)?"check":"";
    document.body.classList.toggle("outdated",!!live.className);
    live.title=date.format(activity.now*1000);
    for(const el of document.querySelectorAll("time[data-stamp]")){
      el.textContent=relative(activity.now+elapsed-Number(el.dataset.stamp));
      el.title=date.format(el.dataset.stamp*1000);
    }
    if(!busy && delay && !paused() && performance.now()-attempted>=delay*1000) refresh(span);
  }
  function populate(){
    const start=byId("ban-start");
    start.textContent=t("Since ","Dal ")+date.format(Number(start.dataset.start)*1000);
    const selectedTime=span ? date.format(span[0]*1000)+" – "+date.format(Math.min(activity.now,span[1]+3600)*1000) : periodName;
    find(".flow-head p").textContent=t("Internet flows","Flussi Internet")+" · "+selectedTime+" · "+t("local time","ora locale");
    const tile=byId("tile-inspector");
    const intel=byId("intel").querySelector("[data-cases]");
    if(intel){
      const d=intel.dataset;
      tile.querySelector("strong").textContent=d.cases;
      tile.querySelector("small").textContent=t("Cases · probes ","Casi · sonde ")+d.fresh+"/"+d.scope;
      tile.title="MojaAgent · "+t("Model","Modello")+" "+d.model;
    }else if(tile.getAttribute("href")==="#intel"){
      tile.querySelector("small").textContent=t("Unavailable","Non disponibile");
    }
    const rules=byId("rule-list");
    rules.replaceChildren();
    if(!activity.rules.length) node(rules,"p",t("Network block management requires additional permissions.","La gestione richiede il permesso di blocco."));
    let ready=0,applied=0,waiting=0;
    for(const [name,state,entries] of activity.rules){
      const confirmed=state==="applied";
      if(confirmed) {ready++;applied+=entries.length;} else waiting+=entries.length;
      const row=node(rules,"div");row.className="rule-row";
      node(row,"b",name);
      const note=state==="unknown"?t("No recent report","Nessuna conferma recente"):confirmed?
        t("Confirmed","Confermati")+" · "+entries.length:t("Pending","In attesa")+" · "+entries.length;
      node(row,"small",note).className=confirmed?"":"unknown";
      link(row,t("Manage","Gestisci")+" →",{probe:name},"#peer-blocks");
      for(const [way,target,expires] of entries){
        const line=node(rules,"div");line.className="policy";
        node(line,"code",(way==="in"?"↙ ":"↗ ")+target);
        node(line,"small",expires?date.format(expires*1000):t("Until removed","Fino a revoca"));
      }
    }
    if(activity.rules.length){
      // Automatic Fleet mode and manual network rules are independent.
      const defense=byId("tile-defense").querySelector("small");
      if(waiting) defense.textContent+=" · "+waiting+t(" blocks pending"," blocchi in attesa");
      const meta=node(rules,"p",t("Applied","Applicati")+" "+applied+" · "+t("Unconfirmed","Da confermare")+" "+waiting+
        " · "+t("Synchronized","Allineate")+" "+ready+"/"+activity.rules.length);
      rules.prepend(meta);
    }
    for(const el of document.querySelectorAll(".op-tile strong")){
      if(el.childElementCount===0 && /^\d+$/.test(el.textContent)) el.textContent=number(Number(el.textContent));
    }
  }

  function reauthorize(){
    // Discard the previous operator's data before any login or access change.
    document.body.replaceChildren();
    history.replaceState(null,"");
    location.reload();
  }
  async function refresh(nextSpan){
    if(busy)return;
    const changed=nextSpan!==span;
    const editing=()=>document.querySelector("#op-bottom :focus, #op-bottom details[open]");
    const initial=editing();
    const url=new URL(location.href);
    url.hash="";
    if(nextSpan)url.searchParams.set("span",nextSpan.join("-"));
    else url.searchParams.delete("span");
    const control=new AbortController();
    const timer=setTimeout(()=>control.abort(),12000);
    busy=true;failure="";tick();
    try{
      const response=await fetch(url,{mode:"same-origin",credentials:"same-origin",redirect:"manual",cache:"no-store",signal:control.signal});
      if(response.type==="opaqueredirect" || [401,403].includes(response.status)) return reauthorize();
      if(!response.ok || !response.headers.get("content-type")?.startsWith("text/html"))throw Error();
      const page=new DOMParser().parseFromString(await response.text(),"text/html");
      const map=page.getElementById("traffic-map");
      if(!map) return reauthorize();
      const payload=JSON.parse(map.dataset.traffic);
      if(!payload.activity || !page.getElementById("op-top") || !page.getElementById("op-bottom"))throw Error();
      const rights=doc=>[".fleet-head .pill",".overview nav .tabs"].map(sel=>doc.querySelector(sel)?.textContent).join("|");
      if(rights(page)!==rights(document) || Object.keys(payload.probes).join(",")!==names.join(",") ||
          payload.manage.join(",")!==manage.join(",")){
        return reauthorize();
      }
      if(pointers.size || drag!=null || (editing() && editing()!==initial))return;
      const scroll=list.scrollTop, top=detail.scrollTop;
      for(const id of ["op-top","op-bottom"]){
        const el=page.getElementById(id);
        const open=[...byId(id).querySelectorAll("details[open]")].map(d=>d.querySelector("summary")?.textContent);
        for(const d of el.querySelectorAll("details")) d.open=open.includes(d.querySelector("summary")?.textContent);
        byId(id).replaceWith(el);
      }
      ({probes, rows, addresses, anchors, hubs, legacy, truncated, activity, span}=payload);
      root.dataset.traffic=map.dataset.traffic;
      if(!span)url.searchParams.delete("span");
      url.hash=location.hash;
      history.replaceState(history.state,"",url);
      for (const ip of aliases.keys()) if (!Object.hasOwn(addresses,ip)) aliases.delete(ip);
      routes=buildRoutes();countries=buildCountries();
      if(changed)fit=true;
      highlighted="";tip.hidden=true;
      populate();chart();update();
      list.scrollTop=scroll;detail.scrollTop=top;
      lastSync=performance.now();
    }catch{
      failure=t("Sync failed","Dati non aggiornati");
    }finally{
      clearTimeout(timer);
      busy=false;attempted=performance.now();
      if(root.isConnected) tick();
    }
  }
  function setRoom(on){
    document.body.classList.toggle("ops-room",on);
    if(on)document.querySelectorAll("details[open]").forEach(el=>{el.open=false;});
    room.setAttribute("aria-pressed",String(on));
    room.textContent=on?t("Exit room","Esci dalla sala")+" ↙":t("Control room","Sala controllo")+" ↗";
    history.replaceState({...history.state,room:on},"");
    window.scrollTo(0,0);
    tick();
  }
  room.onclick=()=>setRoom(!immersive());
  byId("op-top").parentElement.addEventListener("click",event=>{
    if(immersive() && event.target.closest('#op-top a[href^="#"]'))setRoom(false);
  });
  document.addEventListener("keydown",event=>{
    if(event.key==="Escape" && immersive() && !root.classList.contains("expanded")){
      event.stopImmediatePropagation(); setRoom(false);
    }
  },true);
  byId("sync-now").onclick=()=>refresh(span);
  interval.onchange=()=>{
    const url=new URL(location.href);
    const hidden=document.querySelector('.filters [name="refresh"]') || node(document.querySelector(".filters"),"input");
    hidden.type="hidden";hidden.name="refresh";hidden.value=interval.value;
    if(period())url.searchParams.set("refresh",interval.value);
    else url.searchParams.delete("refresh");
    for (const a of document.querySelectorAll(".overview nav a,.fleet-head .seg a")){
      const target=new URL(a.href);
      if(["access","integrations"].includes(target.searchParams.get("view"))) continue;
      if(period())target.searchParams.set("refresh",interval.value);
      else target.searchParams.delete("refresh");
      a.href=target.href;
    }
    history.replaceState(history.state,"",url);
    attempted=performance.now();tick();
    if(period())refresh(span);
  };
  populate();
  if(history.state?.room)setRoom(true);
  tick();
  setInterval(tick,1000);
  new ResizeObserver(chart).observe(graph);
  update();
  new ResizeObserver(draw).observe(stage);
});
