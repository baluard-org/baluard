(()=>{function G(e){let n=e.password||"",i=e.username||"",p=e.totpCode||"",u=S("password").filter(d=>!C(d));if(u.length===0){let d=S("text").concat(S("email")).filter(l=>!C(l));i&&d.length>0&&_(d[0],i),p&&q(p);return}let a=u[0];_(a,n);let y=a.form,f=null;if(y){let d=Array.from(Element.prototype.querySelectorAll.call(y,"input")),l=d.indexOf(a),x=d.slice(0,l).filter(k=>B(k)&&L(k)&&!C(k));f=x[x.length-1]||null}f||(f=S("text").concat(S("email")).find(l=>!C(l)&&Node.prototype.compareDocumentPosition.call(a,l)&Node.DOCUMENT_POSITION_PRECEDING)||null),i&&f&&_(f,i),p&&q(p)}function S(e){return Array.from(Document.prototype.querySelectorAll.call(document,`input[type="${e}"]`)).filter(L)}function q(e){let n=Q()[0];return n&&_(n,e),!!n}function B(e){let n=(e.type||"text").toLowerCase();return n==="text"||n==="email"||n==="tel"||n==="username"}function L(e){if(!e||!e.getBoundingClientRect)return!1;let n=e.getBoundingClientRect();if(n.width<2||n.height<2)return!1;let i=n.right+(window.scrollX||0),p=n.bottom+(window.scrollY||0);if(i<=0||p<=0)return!1;let u=e;for(;u&&u.nodeType===1;){let a=window.getComputedStyle(u);if(a.display==="none"||a.visibility==="hidden"||a.opacity!==void 0&&a.opacity!==""&&Number(a.opacity)<.1)return!1;u=u.parentElement}return!0}function _(e,n){let i=e.tagName==="TEXTAREA"?HTMLTextAreaElement.prototype:HTMLInputElement.prototype,p=Object.getOwnPropertyDescriptor(i,"value")?.set;try{p?p.call(e,n):e.value=n}catch{e.value=n}e.dispatchEvent(new Event("input",{bubbles:!0})),e.dispatchEvent(new Event("change",{bubbles:!0})),re(e)}var z="baluard-fill-flash-style",N="baluard-fill-flash";function re(e){if(!e||!e.classList)return;let n=e.ownerDocument;if(!n.getElementById(z)){let i=n.createElement("style");i.id=z,i.textContent=`@keyframes baluard-fill-glow{0%{box-shadow:0 0 0 0 rgba(179,229,92,0)}10%{box-shadow:0 0 0 4px rgba(179,229,92,.75)}25%{box-shadow:0 0 12px 0 rgba(179,229,92,.7)}40%{box-shadow:0 0 3px -1px rgba(179,229,92,.4)}55%{box-shadow:0 0 12px 0 rgba(179,229,92,.7)}70%{box-shadow:0 0 3px -1px rgba(179,229,92,.4)}85%{box-shadow:0 0 12px 0 rgba(179,229,92,.7)}100%{box-shadow:0 0 0 0 rgba(179,229,92,0)}}.${N}{animation:baluard-fill-glow 1.65s ease-in-out}`,(n.head||n.documentElement).appendChild(i)}e.classList.remove(N),e.offsetWidth,e.classList.add(N),clearTimeout(e.__baluardFlashTimer),e.__baluardFlashTimer=setTimeout(()=>{e.classList.remove(N),delete e.__baluardFlashTimer},1700)}var K=["2facode","approvalscode","mfacode","onetimecode","onetimepassword","otccode","otcconfirmation","otpcode","secondfactor","securitycode","totp","totpcode","twofa","twofactor","twofactorcode","verificationcode"],ae=new Set(K),se=new RegExp(K.join("|")),le=new Set(["code","otp","pin","2fa","mfa","otc"]),U=new Set(["captcha","forgot","search","query","find","go","zip","postal","postcode","promo","coupon","discount","product","language","reference","redirect","phone","country","dial","area","tel","currency","tax","cvv","cvc","csc","card","payment","secret","seed","uri","url","issuer","label","nickname","length","period","algorithm"]);function $(e){return(e||"").toLowerCase().replace(/[^a-z0-9]+/g,"")}function j(e){if(!e||e.tagName!=="INPUT")return-1;let n=(e.type||"text").toLowerCase();if(!(B(e)||n==="number"||n==="password")||e.readOnly||e.disabled)return-1;let i=parseInt(e.getAttribute("maxlength"),10),p=parseInt(e.getAttribute("size"),10);if(Number.isFinite(i)&&i<=1||Number.isFinite(p)&&p===1&&!Number.isFinite(i))return-1;let u=(e.getAttribute("autocomplete")||"").trim().toLowerCase().split(/\s+/).filter(Boolean);if(u.includes("one-time-code"))return 0;if(u.some(g=>g.startsWith("cc-")))return-1;let a=[e.name,e.id].filter(Boolean),y=[e.getAttribute("placeholder"),e.getAttribute("aria-label")].filter(Boolean),f=g=>String(g).replace(/([a-z0-9])([A-Z])/g,"$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean),d=a.flatMap(f),l=[...d,...y.flatMap(f)];if(d.some(g=>U.has(g))||Number.isFinite(i)&&i<5)return-1;if(a.some(g=>se.test($(g)))||y.some(g=>ae.has($(g))))return 1;let x=/(?:\\d|\[0-9\])\{(\d+)\}/.exec(e.getAttribute("pattern")||"");return!((e.getAttribute("inputmode")||"").toLowerCase()==="numeric"||!!x&&+x[1]>=4&&+x[1]<=8||Number.isFinite(i)&&i>=5&&i<=8)||l.some(g=>U.has(g))?-1:l.some(g=>le.has(g))?2:-1}function C(e){return j(e)>=0}function Q(){return Array.from(Document.prototype.querySelectorAll.call(document,"input")).filter(e=>L(e)).map(e=>({input:e,tier:j(e)})).filter(e=>e.tier>=0).sort((e,n)=>e.tier-n.tier).map(e=>e.input)}var ce=/\b(user|username|email|e-mail|login|log-in|signin|sign-in|account|mail)\b/i;function M(e){if(!e||e.tagName!=="INPUT"||C(e))return!1;if((e.type||"text").toLowerCase()==="password")return!0;if(!B(e))return!1;let i=(e.getAttribute("autocomplete")||"").toLowerCase();if(i==="username"||i==="email"||i==="current-password")return!0;let p=[e.name,e.id,e.getAttribute("placeholder"),e.getAttribute("aria-label")].filter(Boolean).join(" ");if(ce.test(p))return!0;if(e.form){let u=Array.from(Element.prototype.querySelectorAll.call(e.form,"input")),a=u[u.indexOf(e)+1];if(a&&(a.type||"").toLowerCase()==="password")return!0}return!1}var Z="settings",de={inlineAutofill:!0,copyTotp:!0,clipboardClearSeconds:60,enablePasskeys:!0,defaultPasswordManager:!0,backendMode:"native",standaloneConfig:{provider:"github",repo:"",branch:"main",baseUrl:"",keepInSession:!1}},pe=[0,10,30,60,120];function Y(e){if(e==null||e==="")return 60;let n=Number(e);return pe.includes(n)?n:60}async function W(){return new Promise(e=>{chrome.storage.local.get([Z],n=>{let i=n&&n[Z];e({...de,...i||{}})})})}function X(e){switch(e){case"no-daemon":return"appRequired";case"locked":return"locked";case"version-skew":return"updateApp";case"not-paired":return"notPaired";default:return"noMatches"}}var ue=7;function fe(e,n){let i=Number(e)>0?Number(e):30,p=i-Math.floor(n)%i;return{seconds:p,expiring:p<=ue,period:i}}(()=>{if(window.__baluardInline)return;window.__baluardInline=!0;let e={en:{noMatches:"No logins for this site",loading:"Loading\u2026",codeCopied:"Code copied",codeCopyFailed:"Copy failed",noCode:"No code available",fillFailed:"Couldn't fill this field",multiVaultNote:"Some logins come from another vault",appRequired:"Open the Baluard app to fill logins",locked:"Unlock the Baluard app to fill logins",updateApp:"Update the Baluard app to continue",notPaired:"Connect this browser to the Baluard app"},es:{noMatches:"No hay inicios de sesi\xF3n para este sitio",loading:"Cargando\u2026",codeCopied:"C\xF3digo copiado",codeCopyFailed:"Error al copiar",noCode:"Sin c\xF3digo disponible",fillFailed:"No se pudo rellenar este campo",multiVaultNote:"Algunos inicios de sesi\xF3n vienen de otra b\xF3veda",appRequired:"Abre la app de Baluard para rellenar inicios de sesi\xF3n",locked:"Desbloquea la app de Baluard para rellenar inicios de sesi\xF3n",updateApp:"Actualiza la app de Baluard para continuar",notPaired:"Vincula este navegador con la app de Baluard"}},n=t=>{let o=(navigator.language||"en").toLowerCase().startsWith("es")?"es":"en";return(e[o]||e.en)[t]||t},i=document.createElement("div");i.setAttribute("data-baluard-inline","");let p=i.attachShadow({mode:"closed"});p.innerHTML=`
    <style>
      :host { all: initial; }
      * { box-sizing: border-box; margin: 0; padding: 0; }
      .icon {
        position: fixed;
        width: 22px;
        height: 22px;
        border-radius: 6px;
        background: #0f2022;
        border: 1px solid #1d3a3d;
        display: none;
        align-items: center;
        justify-content: center;
        cursor: pointer;
        z-index: 2147483646;
        box-shadow: 0 1px 4px rgba(0,0,0,0.4);
      }
      .icon:hover { background: #14292c; }
      .icon svg { display: block; }
      .menu {
        position: fixed;
        width: 280px;
        max-height: 260px;
        overflow-y: auto;
        background: #0b1517;
        border: 1px solid #1d3a3d;
        border-radius: 10px;
        box-shadow: 0 8px 24px rgba(0,0,0,0.5);
        z-index: 2147483647;
        display: none;
        font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
        font-size: 13px;
        color: #f3f4f6;
      }
      .menu.open { display: block; }
      .menu-status { padding: 12px; color: #a2b7ba; }
      .menu-note { padding: 8px 12px 0; font-size: 11px; opacity: 0.85; }
      .entry {
        display: flex;
        flex-direction: row;
        align-items: center;
        gap: 10px;
        padding: 9px 12px;
        cursor: pointer;
      }
      .entry:hover, .entry:focus-visible { background: #14292c; outline: none; }
      .entry-text { min-width: 0; display: flex; flex-direction: column; gap: 2px; }
      .entry-name { font-weight: 600; overflow-wrap: anywhere; }
      .entry-user { color: #a2b7ba; font-size: 12px; word-break: break-all; }
      .entry-key { display: flex; align-items: center; flex-shrink: 0; }
      /* Bitwarden-parity countdown ring: inner sweep drains clockwise, the
         remaining seconds sit centered; the whole ring goes danger-red at
         7s and under so the user can wait for a fresh code instead of
         autofilling a stale one. */
      .otp-ring { position: relative; width: 28px; height: 28px; flex-shrink: 0; }
      .otp-ring svg { display: block; width: 100%; height: 100%; transform: rotate(-90deg); }
      .otp-ring circle { fill: none; }
      .otp-ring-track { stroke: #1d3a3d; stroke-width: 1; }
      .otp-ring-sweep { stroke: #b3e55c; stroke-width: 3; stroke-linecap: round; stroke-dasharray: 78.5; }
      .otp-ring-sec {
        position: absolute;
        top: 50%;
        left: 50%;
        transform: translate(-50%, -50%);
        font-size: 9px;
        font-weight: 600;
        color: #f3f4f6;
        font-variant-numeric: tabular-nums;
      }
      .otp-ring.expiring .otp-ring-sweep { stroke: #f87171; }
      .otp-ring.expiring .otp-ring-sec { color: #f87171; }
      .status {
        position: fixed;
        display: none;
        padding: 7px 12px;
        background: #0b1517;
        border: 1px solid #1d3a3d;
        border-radius: 8px;
        box-shadow: 0 4px 14px rgba(0,0,0,0.45);
        z-index: 2147483647;
        font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
        font-size: 12px;
        color: #f3f4f6;
        pointer-events: none;
      }
    </style>
    <div class="icon" title="Baluard" part="icon" aria-label="Baluard">
      <!-- Brand mark from baluard/assets/baluard-lock-only.svg; gradient IDs
           namespaced (bld-*) so page SVGs cannot collide in the shadow root. -->
      <svg width="13" height="13" viewBox="0 0 512 512">
        <defs>
          <linearGradient id="bld-shackle" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stop-color="#ded8fc" />
            <stop offset="100%" stop-color="#cfc6f9" />
          </linearGradient>
          <linearGradient id="bld-body" x1="20%" y1="0%" x2="80%" y2="100%">
            <stop offset="0%" stop-color="#c5f279" />
            <stop offset="50%" stop-color="#b3e55c" />
            <stop offset="100%" stop-color="#9dce47" />
          </linearGradient>
        </defs>
        <path d="M 172 205 V 150 C 172 103 209 66 256 66 C 303 66 340 103 340 150 V 205 H 294 V 150 C 294 128 277 111 256 111 C 235 111 218 128 218 150 V 205 Z" fill="url(#bld-shackle)" />
        <path d="M 136 205 H 184 V 228 H 228 V 205 H 284 V 228 H 328 V 205 H 376 C 384 205 388 209 388 217 V 405 C 388 424 374 438 355 438 H 157 C 138 438 124 424 124 405 V 217 C 124 209 128 205 136 205 Z" fill="url(#bld-body)" />
        <path d="M317.8351477449456 361.56298600311044Q317.8351477449456 347.19284603421465 304.98911353032656 337.6127527216174L281.6920684292379 320.4121306376361L295.6267496111975 309.5256609642302Q303.02954898911355 303.646967340591 303.02954898911355 294.50233281493Q303.02954898911355 280.56765163297047 288.8771384136858 272.07620528771383Q276.68429237947123 264.89113530326597 262.0964230171073 264.89113530326597Q248.59720062208396 264.89113530326597 226.82426127527214 273.38258164852255Q211.800933125972 279.04354587869364 203.09175738724727 282.3094867807154Q194.38258164852255 285.5754276827372 191.98755832037324 286.01088646967344V291.0186625194401Q205.05132192846034 296.8973561430793 205.05132192846034 315.6220839813375V377.45723172628306Q205.05132192846034 383.9891135303266 199.17262830482113 394.0046656298601L193.51166407465007 403.8024883359254V408.37480559875587Q202.00311041990668 404.67340590979785 204.18040435458786 404.0202177293935Q208.09953343701397 402.27838258164854 216.3732503888025 402.27838258164854Q223.12286158631414 402.27838258164854 237.71073094867805 405.3265940902022Q252.29860031104198 408.37480559875587 259.04821150855366 408.37480559875587Q276.248833592535 408.37480559875587 296.27993779160187 393.78693623639197Q317.8351477449456 377.8926905132193 317.8351477449456 361.56298600311044ZM278.6438569206843 294.50233281493Q278.6438569206843 302.99377916018665 269.71695178849143 311.9206842923795Q264.7091757387247 316.9284603421462 250.3390357698289 325.2021772939347Q244.67807153965785 328.4681181959565 240.3234836702955 331.40746500777607Q235.96889580093313 334.3468118195957 232.92068429237946 336.74183514774495Q232.48522550544322 336.3063763608087 231.61430793157075 336.3063763608087Q231.61430793157075 336.3063763608087 229.43701399688956 336.74183514774495L229.00155520995332 319.5412130637636L228.7838258164852 302.1228615863142Q228.34836702954897 290.58320373250393 238.14618973561429 282.3094867807154Q247.50855365474337 274.68895800933126 259.04821150855366 274.68895800933126Q262.9673405909798 274.68895800933126 266.55987558320373 276.3219284603422Q270.15241057542767 277.95489891135304 272.7651632970451 280.67651632970455Q275.3779160186625 283.398133748056 277.01088646967344 286.99066874027994Q278.6438569206843 290.58320373250393 278.6438569206843 294.50233281493ZM288.4416796267496 372.8849144634526Q288.4416796267496 382.4650077760498 279.29704510108866 389.8678071539658Q269.93468118195955 397.48833592534993 260.57231726283044 397.48833592534993Q244.2426127527216 397.48833592534993 236.18662519440124 383.5536547433904Q229.43701399688956 372.23172628304826 229.43701399688956 354.81337480559876Q229.43701399688956 351.76516329704515 240.5412130637636 344.144634525661Q251.86314152410574 336.74183514774495 255.78227060653188 336.74183514774495Q262.7496111975116 336.74183514774495 275.59564541213064 351.1119751166408Q288.4416796267496 365.6998444790047 288.4416796267496 372.8849144634526Z" fill="#091315" />
      </svg>
    </div>
    <div class="menu" role="listbox" aria-label="Baluard logins"></div>
    <div class="status" role="status" aria-live="polite"></div>
  `;let u=p.querySelector(".icon"),a=p.querySelector(".menu"),y=p.querySelector(".status"),f=null,d=!1,l=null,x="";function k(){i.isConnected||document.documentElement.appendChild(i)}function g(){if(!f||!f.isConnected)return I();let t=f.getBoundingClientRect(),o=f.offsetHeight||t.height||22,s=Math.max(4,Math.round(t.top+(o-22)/2)),r=Math.max(4,Math.round(t.right-26));u.style.left=`${r}px`,u.style.top=`${s}px`}function F(){let t=u.getBoundingClientRect(),o={top:t.bottom+6,left:t.right-280},s=a.offsetHeight||260;o.top+s>window.innerHeight&&(o.top=Math.max(4,t.top-s-6)),a.style.top=`${Math.round(o.top)}px`,a.style.left=`${Math.round(Math.max(4,o.left))}px`}function J(t){f=t,k(),u.style.display="flex",g()}function I(){f=null,u.style.display="none",v()}function v(){a.classList.remove("open"),d=!1,oe()}async function ee(){if(d)return v();d=!0,l=f,x=(l&&l.type||"").toLowerCase(),a.classList.add("open"),a.innerHTML=`<div class="menu-status">${A(n("loading"))}</div>`,F();try{let[t,o]=await Promise.all([chrome.runtime.sendMessage({action:"inline.matches"}),chrome.runtime.sendMessage({action:"inline.passkeys"}).catch(()=>null)]);if(t&&!t.ok){if(!d)return;a.innerHTML=`<div class="menu-status">${A(n(X(t.code)))}</div>`;return}let s=t&&t.ok?V(t.payload):null,r=s&&s.matches||[],c=o&&o.ok&&o.payload?V(o.payload).rows||[]:[];te(r,!!(s&&s.multiVault),c)}catch{if(!d)return;a.innerHTML=`<div class="menu-status">${A(n("noMatches"))}</div>`}}function te(t,o=!1,s=[]){if(d){if(t.length===0&&s.length===0){a.innerHTML=`<div class="menu-status">${A(n("noMatches"))}</div>`;return}a.innerHTML="";for(let r of s){let c=document.createElement("div");c.className="entry",c.setAttribute("role","option"),c.tabIndex=0;let h=document.createElement("span");h.className="entry-key",h.setAttribute("aria-hidden","true"),h.innerHTML='<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#b3e55c" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>',c.appendChild(h);let b=document.createElement("div");b.className="entry-text";let m=document.createElement("div");if(m.className="entry-name",m.textContent=r.name||"",b.appendChild(m),r.username){let E=document.createElement("div");E.className="entry-user",E.textContent=r.username,b.appendChild(E)}c.appendChild(b),c.__pkId=r.credential_id,c.addEventListener("click",()=>P(r.credential_id)),c.addEventListener("keydown",E=>{(E.key==="Enter"||E.key===" ")&&(E.preventDefault(),P(r.credential_id))}),a.appendChild(c)}if(o){let r=document.createElement("div");r.className="menu-status menu-note",r.textContent=n("multiVaultNote"),a.appendChild(r)}for(let r of t){let c=document.createElement("div");if(c.className="entry",c.setAttribute("role","option"),c.tabIndex=0,r.totp&&r.totp_period){let m=document.createElement("span");m.className="otp-ring",m.dataset.period=String(r.totp_period),m.setAttribute("aria-hidden","true"),m.innerHTML='<svg viewBox="0 0 29 29"><circle class="otp-ring-track" cx="14.5" cy="14.5" r="14"></circle><circle class="otp-ring-sweep" cx="14.5" cy="14.5" r="12.5"></circle></svg><span class="otp-ring-sec"></span>',c.appendChild(m)}let h=document.createElement("div");h.className="entry-text";let b=document.createElement("div");if(b.className="entry-name",b.textContent=r.name||"",h.appendChild(b),r.username){let m=document.createElement("div");m.className="entry-user",m.textContent=r.username,h.appendChild(m)}c.appendChild(h),c.addEventListener("click",()=>R(r.id,r.vault_slug)),c.addEventListener("keydown",m=>{(m.key==="Enter"||m.key===" ")&&(m.preventDefault(),R(r.id,r.vault_slug))}),a.appendChild(c)}d&&F(),a.querySelector(".otp-ring")&&ne()}}let T=null;function ne(){if(T)return;let t=()=>{ie(),T=setTimeout(t,1e3-Date.now()%1e3)};t()}function oe(){T&&(clearTimeout(T),T=null)}function ie(){if(!d)return;let t=Date.now()/1e3;for(let o of a.querySelectorAll(".otp-ring")){let{seconds:s,expiring:r,period:c}=fe(Number(o.dataset.period),t),h=o.querySelector(".otp-ring-sweep");h&&(h.style.strokeDashoffset=String((c-s)/c*78.5));let b=o.querySelector(".otp-ring-sec");b&&(b.textContent=String(s)),o.classList.toggle("expiring",r)}}async function P(t){let o=l&&l.isConnected?l:f;v();try{let s=await chrome.runtime.sendMessage({action:"inline.pickPasskey",credential_id:t});s&&!s.ok&&w(n("fillFailed"),o)}catch{o&&w(n("fillFailed"),o)}}async function R(t,o){if(!l||!l.isConnected||(l.type||"").toLowerCase()!==x){v();return}let s=C(l)?"totp":"login",r=Q().length>0,c=l;v();try{let h=await chrome.runtime.sendMessage({action:"inline.fill",id:t,vault_slug:o||"",mode:s,hasTotpField:r});h&&!h.ok&&w(n(X(h.code)),c)}catch{w(n("fillFailed"),c)}}chrome.runtime.onMessage.addListener((t,o)=>{if(o&&o.id&&o.id!==chrome.runtime.id||!t)return;if(t.type==="baluard-passkey-pick-result"){console.warn("[baluard] passkey pick result: pushed=",t.pushed);return}if(t.type!=="baluard-inline-fill")return;if(!t.expectedOrigin||location.origin!==t.expectedOrigin){console.warn("[baluard] inline fill refused: origin changed during fill");return}let s=l&&l.isConnected?l:f;t.kind==="totp"?t.totpCode?l&&l.isConnected&&(l.type||"").toLowerCase()===x?(_(l,t.totpCode),H(t,l,t.totpCode)):w(n("fillFailed"),s):w(n("noCode"),s):(G(t.credential),t.credential&&t.credential.totpCode&&H(t,s,t.credential.totpCode)),v(),I()});function H(t,o,s){t.copied?w(n("codeCopied"),o):t.clipboardFallback&&navigator.clipboard&&navigator.clipboard.writeText?navigator.clipboard.writeText(s).then(async()=>{let r=Y((await W()).clipboardClearSeconds);r>0&&setTimeout(()=>navigator.clipboard.writeText(" ").catch(()=>{}),r*1e3),w(n("codeCopied"),o)},()=>w(n("codeCopyFailed"),o)):t.copyFailed&&w(n("codeCopyFailed"),o)}document.addEventListener("focusin",t=>{let o=t.target;o&&o.tagName==="INPUT"&&L(o)&&(M(o)||C(o))?J(o):d&&o&&o.tagName==="INPUT"&&!M(o)&&!C(o)&&v()},!0),document.addEventListener("focusin",t=>{f&&t.target!==f&&!i.contains(t.target)&&(t.target&&t.target.tagName==="INPUT"&&(M(t.target)||C(t.target))||I())},!0),document.addEventListener("click",t=>{d&&!i.contains(t.target)&&v()},!0);let D=()=>{g(),d&&F()};addEventListener("scroll",D,{capture:!0,passive:!0}),addEventListener("resize",D,{passive:!0}),u.addEventListener("mousedown",t=>t.preventDefault()),u.addEventListener("click",t=>{t.preventDefault(),t.stopPropagation(),ee()});let O=null;function w(t,o){let s=o||f;if(!s||!s.getBoundingClientRect)return;k(),y.textContent=t;let r=s.getBoundingClientRect();y.style.left=`${Math.max(4,Math.round(r.right-170))}px`,y.style.top=`${Math.max(4,Math.round(r.bottom+6))}px`,y.style.display="block",O&&clearTimeout(O),O=setTimeout(()=>{y.style.display="none"},2200)}function A(t){return String(t).replace(/[&<>"']/g,o=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[o])}function V(t){if(t&&typeof t=="object")return t;try{return JSON.parse(typeof t=="string"?t:"{}")}catch{return{}}}})();})();
