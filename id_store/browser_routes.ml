type request = {
  method_ : string;
  path : string;
  headers : (string * string) list;
  fields : (string * string) list;
  body_bytes : int;
}

type response = {
  status : int;
  headers : (string * string) list;
  body : string;
}

let no_store =
  [ ("Cache-Control", "no-store"); ("X-Content-Type-Options", "nosniff") ]

let respond ?(extra = []) status body =
  { status; headers = no_store @ extra; body }

let refused status = respond status "Request refused"

let safe_ascii value =
  value <> ""
  && String.for_all
       (fun c ->
         let n = Char.code c in
         n > 32 && n < 127)
       value

let cookie_token value =
  value <> ""
  && String.for_all
       (function
         | 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '-' | '_' -> true | _ -> false)
       value

let dns_label value =
  let n = String.length value in
  n > 0 && n <= 63
  && value.[0] <> '-'
  && value.[n - 1] <> '-'
  && String.for_all
       (function 'a' .. 'z' | '0' .. '9' | '-' -> true | _ -> false)
       value

let dns_name value =
  String.length value <= 253
  && List.length (String.split_on_char '.' value) >= 2
  && List.for_all dns_label (String.split_on_char '.' value)

let valid_configuration ~issuer ~rp_id ~host =
  (host = "127.0.0.1" || host = "::1")
  && safe_ascii issuer && safe_ascii rp_id
  && String.length issuer > 8
  && String.sub issuer 0 8 = "https://"
  &&
  let hostname = String.sub issuer 8 (String.length issuer - 8) in
  dns_name hostname && dns_name rp_id && hostname = rp_id

let header name headers =
  match
    List.filter
      (fun (key, _) -> String.equal (String.lowercase_ascii key) name)
      headers
  with
  | [ (_, value) ] when value <> "" -> Some value
  | _ -> None

let cookie name headers =
  let cookies =
    List.filter_map
      (fun (key, value) ->
        if String.lowercase_ascii key = "cookie" then Some value else None)
      headers
  in
  let parts = List.concat_map (String.split_on_char ';') cookies in
  let named =
    List.filter_map
      (fun part ->
        match String.index_opt part '=' with
        | None -> None
        | Some index ->
            let key = String.trim (String.sub part 0 index) in
            if key = name then
              Some
                (String.sub part (index + 1) (String.length part - index - 1))
            else None)
      parts
  in
  match named with [ value ] when cookie_token value -> Some value | _ -> None

let field name fields =
  match List.filter (fun (key, _) -> key = name) fields with
  | [ (_, value) ] when value <> "" -> Some value
  | _ -> None

let exact_fields allowed fields =
  List.length fields = List.length allowed
  && List.for_all (fun key -> Option.is_some (field key fields)) allowed
  && List.for_all (fun (key, _) -> List.mem key allowed) fields

let html_escape value =
  let out = Buffer.create (String.length value) in
  String.iter
    (function
      | '&' -> Buffer.add_string out "&amp;"
      | '<' -> Buffer.add_string out "&lt;"
      | '>' -> Buffer.add_string out "&gt;"
      | '"' -> Buffer.add_string out "&quot;"
      | '\'' -> Buffer.add_string out "&#39;"
      | c -> Buffer.add_char out c)
    value;
  Buffer.contents out

let cookie_attributes name value =
  name ^ "=" ^ value ^ "; Secure; HttpOnly; Path=/; SameSite=Lax"

let enrolment_script =
  {|(() => {
  const form = document.querySelector('#enrolment-form');
  const status = document.querySelector('#status');
  const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')
    .padEnd(Math.ceil(value.length / 4) * 4, '=')), c => c.charCodeAt(0));
  const encode = value => btoa(String.fromCharCode(...new Uint8Array(value)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const post = (url, body) => fetch(url, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const grant = form.elements.grant.value;
    const csrf = form.elements.csrf.value;
    status.textContent = 'Enrolment in progress';
    try {
      const started = await post('enrolment/begin', { csrf, grant });
      if (!started.ok) throw new Error('begin refused');
      const { context, challenge, rpId } = await started.json();
      const credential = await navigator.credentials.create({ publicKey: {
        challenge: decode(challenge), rp: { id: rpId, name: 'Local identity' },
        user: { id: decode(context), name: 'owner', displayName: 'Owner' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' }, timeout: 60000,
      } });
      const finished = await post('enrolment/finish', {
        csrf, grant, context,
        clientDataJSON: encode(credential.response.clientDataJSON),
        attestationObject: encode(credential.response.attestationObject),
      });
      if (!finished.ok) throw new Error('finish refused');
      status.textContent = 'Enrolment complete. Sign in to continue.';
    } catch (_) {
      status.textContent = 'Enrolment refused. Ask the operator for a new grant.';
    } finally {
      form.elements.grant.value = '';
    }
  });
})();|}

module Make (Dependencies : Local_login.DEPENDENCIES) = struct
  module Safe_dependencies = struct
    let now = Dependencies.now
    let audit = Dependencies.audit

    let fresh_session () =
      match Dependencies.fresh_session () with
      | Ok secret when cookie_token secret -> Ok secret
      | Ok _ | Error () -> Error ()
  end

  module Login = Browser_login.Make (Safe_dependencies)

  type enrolment = {
    location : Local_db.location;
    coordinator : Local_enrolment.t;
  }

  type runner_target = { alias : string; registration_id : string; runner_id : string;
    launch_scopes : string list; pty_scopes : string list;
    publish_scopes : string list; lifetime_seconds : int }
  type runner_profile = {
    context : Runner_issuance.issuer_context;
    client : Seuil_id_client_registry.Client_registry_v1.authenticated_confidential;
    owner_subject : string;
    targets : runner_target list;
    session_context : Local_passkey_add.t * (unit -> Mtime.t);
  }

  type onboarding_coordinator =
    | Operator_onboarding of Local_onboarding.t
    | Consumer_onboarding of Consumer_onboarding.t

  type t = {
    login : Login.t;
    issuer : string;
    enrolment : enrolment option;
    passkey_add : (Local_passkey_add.t * (unit -> Mtime.t)) option;
    onboarding : (Local_db.location * onboarding_coordinator * (unit -> Mtime.t)) option;
    runner : runner_profile option;
    logout : Local_session_logout.t option;
  }

  let start_config ~enable_enrolment ~database ~issuer ~rp_id ~host =
    if not (valid_configuration ~issuer ~rp_id ~host) then Error ()
    else
      let enrolment =
        if not enable_enrolment then Ok None
        else
          match Local_db.validate_existing ~path:database with
          | Error _ -> Error ()
          | Ok location -> (
              match
                Local_enrolment.configure location ~rp_id ~origin:issuer
              with
              | Ok coordinator -> Ok (Some { location; coordinator })
              | Error _ -> Error ())
      in
      match enrolment with
      | Error () -> Error ()
      | Ok enrolment -> (
          match Login.start ~database ~rp_id ~origin:issuer with
          | Ok login -> Ok { login; issuer; enrolment; passkey_add = None; onboarding=None; runner=None;logout=None }
          | Error _ -> Error ())

  let start ~database ~issuer ~rp_id ~host =
    start_config ~enable_enrolment:false ~database ~issuer ~rp_id ~host

  let start_with_enrolment ~database ~issuer ~rp_id ~host =
    start_config ~enable_enrolment:true ~database ~issuer ~rp_id ~host

  let start_with_passkey_add ~database ~issuer ~rp_id ~host ~owner_subject
      ~mono_clock =
    if not (valid_configuration ~issuer ~rp_id ~host) then Error ()
    else
      match Local_db.validate_existing ~path:database with
      | Error _ -> Error ()
      | Ok location -> (
          match
            Local_passkey_add.configure location ~owner_subject ~rp_id
              ~origin:issuer ~now:Dependencies.now ~mono_clock
          with
          | Error _ -> Error ()
          | Ok coordinator -> (
              let logout = Local_session_logout.configure location ~owner_subject ~rp_id
                ~origin:issuer ~now:Dependencies.now ~mono_clock in
              match logout with
              | Error _ -> Error ()
              | Ok logout ->
              match start ~database ~issuer ~rp_id ~host with
              | Error () -> Error ()
              | Ok t ->
                  Ok { t with passkey_add = Some (coordinator, mono_clock);logout=Some logout }))

  let start_with_onboarding ~database ~issuer ~rp_id ~host ~mono_clock =
    if not(valid_configuration ~issuer ~rp_id ~host) then Error () else
    match Local_db.validate_existing ~path:database with
    | Error _ -> Error ()
    | Ok location ->
      match Local_onboarding.configure location ~rp_id ~origin:issuer
        ~now:Dependencies.now ~mono_clock with
      | Error _ -> Error ()
      | Ok coordinator ->
        match start ~database ~issuer ~rp_id ~host with
        | Error () -> Error ()
        | Ok t -> Ok {t with onboarding=Some(location,Operator_onboarding coordinator,mono_clock)}

  let start_with_consumer_onboarding ~database ~issuer ~rp_id ~host ~profile
      ~mono_clock =
    if not (valid_configuration ~issuer ~rp_id ~host) then Error ()
    else
      match Local_db.validate_existing ~path:database with
      | Error _ -> Error ()
      | Ok location -> (
          match Consumer_onboarding.configure location ~profile ~rp_id
                  ~origin:issuer ~now:Dependencies.now ~mono_clock with
          | Error _ -> Error ()
          | Ok coordinator -> (
              match start ~database ~issuer ~rp_id ~host with
              | Error () -> Error ()
              | Ok t ->
                  Ok { t with onboarding =
                    Some (location, Consumer_onboarding coordinator, mono_clock) }))

  let start_with_runner_issuance ~database ~issuer ~rp_id ~host ~owner_subject
      ~mono_clock ~deadline ~context ~client ~targets =
    let valid_target target =
      target.alias <> "" && String.length target.alias <= 64
      && Seuil_id_client.Tlv.printable target.alias
      && target.registration_id <> "" && String.length target.registration_id <= 128
      && target.runner_id <> "" && String.length target.runner_id <= 128
      && target.launch_scopes = ["runner:create"]
      && target.pty_scopes = ["pty:read";"pty:write"]
      && target.publish_scopes = ["runner:publish"]
      && target.lifetime_seconds >= 1 && target.lifetime_seconds <= 300 in
    let aliases = List.map (fun target -> target.alias) targets in
    if targets = [] || List.length targets > 2
       || not (List.for_all valid_target targets)
       || List.length (List.sort_uniq String.compare aliases) <> List.length aliases
       || not (Runner_issuance.compatible_browser_profile context ~database ~issuer)
    then Error () else
    if not (valid_configuration ~issuer ~rp_id ~host)
       || Mtime.compare (mono_clock ()) deadline >= 0 then Error () else
    match Local_db.validate_existing ~path:database with
    | Error _ -> Error ()
    | Ok location ->
      match Local_passkey_add.configure location ~owner_subject ~rp_id ~origin:issuer
          ~now:Dependencies.now ~mono_clock with
      | Error _ -> Error ()
      | Ok coordinator ->
        match Local_session_logout.configure location ~owner_subject ~rp_id ~origin:issuer
          ~now:Dependencies.now ~mono_clock with
        | Error _ -> Error ()
        | Ok logout ->
        match Login.start_before ~now:mono_clock ~deadline ~database ~rp_id ~origin:issuer with
        | Error _ -> Error ()
        | Ok login ->
          let expired = match Connection.Foreign_primary.capture
              (fun () -> Mtime.compare (mono_clock ()) deadline >= 0) with
            | Ok value -> value
            | Error primary -> Connection.Foreign_primary.after_cleanup primary
                (fun () -> ignore (Login.close login)) in
          if expired then
            (ignore (Login.close login); Error ())
          else Ok {login;issuer;enrolment=None;passkey_add=None;onboarding=None;logout=Some logout;
            runner=Some {context;client;owner_subject;targets;
              session_context=(coordinator,mono_clock)}}

  let close t =
    Fun.protect
      ~finally:(fun () -> ignore (Login.close t.login))
      (fun () ->
        Option.iter
          (fun (coordinator, clock) ->
            match
              Mtime.add_span (clock ()) (Mtime.Span.of_uint64_ns 5_000_000_000L)
            with
            | Some deadline ->
                ignore (Local_passkey_add.close ~deadline coordinator)
            | None -> ())
          t.passkey_add;
        Option.iter (fun profile ->
          let coordinator,clock = profile.session_context in
          match Mtime.add_span (clock ()) (Mtime.Span.of_uint64_ns 5_000_000_000L) with
          | Some deadline -> ignore (Local_passkey_add.close ~deadline coordinator)
          | None -> ()) t.runner;
        Option.iter (fun (_,coordinator,clock) ->
          match Mtime.add_span (clock ()) (Mtime.Span.of_uint64_ns 5_000_000_000L) with
          | Some deadline ->
              (match coordinator with
               | Operator_onboarding coordinator ->
                   ignore (Local_onboarding.close ~deadline coordinator)
               | Consumer_onboarding coordinator ->
                   ignore (Consumer_onboarding.close ~deadline coordinator))
          | None -> ()) t.onboarding)

  let csrf_draw () = Safe_dependencies.fresh_session ()

  let base64url value =
    Base64.encode_string ~pad:false ~alphabet:Base64.uri_safe_alphabet value

  let decode_base64url ~max_bytes value =
    if
      value = ""
      || String.length value > (max_bytes + 2) / 3 * 4
      || not
           (String.for_all
              (function
                | 'A' .. 'Z' | 'a' .. 'z' | '0' .. '9' | '-' | '_' -> true
                | _ -> false)
              value)
    then None
    else
      match
        Base64.decode ~pad:false ~alphabet:Base64.uri_safe_alphabet value
      with
      | Ok bytes
        when String.length bytes <= max_bytes && base64url bytes = value ->
          Some bytes
      | _ -> None

  let json_response status fields =
    respond status
      ~extra:[ ("Content-Type", "application/json; charset=utf-8") ]
      (Yojson.Safe.to_string (`Assoc fields))

  let valid_grant value =
    String.length value = 64
    && String.for_all
         (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false)
         value

  let with_enrolment_connection enrolment run =
    match Local_db.open_current enrolment.location with
    | Error _ -> Error ()
    | Ok connection ->
        let result = try run connection with _ -> Error () in
        ignore (Connection.close connection);
        result

  let current_second () =
    let now = Dependencies.now () in
    if Float.is_finite now && now >= 0. && now < float_of_int max_int then
      Some (int_of_float now)
    else None

  let enrolment_context t (req : request) =
    match
      ( header "origin" req.headers,
        header "content-type" req.headers,
        cookie "__Host-id_enrolment" req.headers,
        field "csrf" req.fields )
    with
    | Some origin, Some "application/json", Some context, Some csrf
      when String.equal origin t.issuer && cookie_token csrf ->
        Some (context, csrf)
    | _ -> None

  let enrolment_row enrolment ~context ~csrf check =
    match current_second () with
    | None -> Error ()
    | Some now ->
        with_enrolment_connection enrolment (fun connection ->
            check connection ~now ~handle:context ~csrf)

  let enrolment_begin t enrolment req =
    match enrolment_context t req with
    | Some (browser_context, csrf)
      when exact_fields [ "csrf"; "grant" ] req.fields -> (
        let grant = Option.get (field "grant" req.fields) in
        if not (valid_grant grant) then refused 403
        else
          let unbound connection ~now ~handle ~csrf =
            match Prelogin.live_challenge connection ~now ~handle ~csrf with
            | Ok None -> Ok ()
            | _ -> Error ()
          in
          match
            enrolment_row enrolment ~context:browser_context ~csrf unbound
          with
          | Error () -> refused 403
          | Ok () -> (
              match
                Local_enrolment.begin_ enrolment.coordinator ~grant_secret:grant
              with
              | Error _ -> refused 403
              | Ok begun -> (
                  let bind connection ~now ~handle ~csrf =
                    match
                      Connection.immediate connection (fun () ->
                          Prelogin.bind_once connection ~now ~handle ~csrf
                            ~value:begun.handle)
                    with
                    | Ok (Ok ()) -> Ok ()
                    | _ -> Error ()
                  in
                  match
                    enrolment_row enrolment ~context:browser_context ~csrf bind
                  with
                  | Error () -> refused 503
                  | Ok () ->
                      json_response 200
                        [
                          ("context", `String (base64url begun.handle));
                          ("challenge", `String (base64url begun.challenge));
                          ( "rpId",
                            `String
                              (String.sub t.issuer 8
                                 (String.length t.issuer - 8)) );
                          ("userVerification", `String "required");
                        ])))
    | _ -> refused 403

  let enrolment_finish t enrolment req =
    match enrolment_context t req with
    | Some (browser_context, csrf)
      when exact_fields
             [
               "csrf"; "grant"; "context"; "clientDataJSON"; "attestationObject";
             ]
             req.fields -> (
        let get key = Option.get (field key req.fields) in
        let grant = get "grant" in
        match
          ( decode_base64url ~max_bytes:32 (get "context"),
            decode_base64url ~max_bytes:4096 (get "clientDataJSON"),
            decode_base64url ~max_bytes:8192 (get "attestationObject") )
        with
        | Some handle, Some client_data_json, Some attestation_object
          when valid_grant grant
               && String.length handle = 32
               && client_data_json <> "" && attestation_object <> "" -> (
            let check connection ~now ~handle:browser_handle ~csrf =
              match
                Prelogin.matches_binding connection ~now ~handle:browser_handle
                  ~csrf ~value:handle
              with
              | Ok () -> Ok ()
              | Error _ -> Error ()
            in
            match
              enrolment_row enrolment ~context:browser_context ~csrf check
            with
            | Error () -> refused 403
            | Ok () -> (
                let response : Seuil.registration_response =
                  { client_data_json; attestation_object }
                in
                match
                  Local_enrolment.finish enrolment.coordinator
                    ~grant_secret:grant ~context_handle:handle ~response
                with
                | Error _ -> refused 403
                | Ok _ -> (
                    let consume connection ~now ~handle ~csrf =
                      match
                        Connection.immediate connection (fun () ->
                            Prelogin.consume connection ~now ~handle ~csrf)
                      with
                      | Ok (Ok ()) -> Ok ()
                      | _ -> Error ()
                    in
                    match
                      enrolment_row enrolment ~context:browser_context ~csrf
                        consume
                    with
                    | Ok () -> respond 200 "Enrolment complete"
                    | Error () -> refused 503)))
        | _ -> refused 403)
    | _ -> refused 403

  let post_context t (req : request) =
    match
      ( header "origin" req.headers,
        header "content-type" req.headers,
        cookie "__Host-id_prelogin" req.headers,
        field "csrf" req.fields )
    with
    | ( Some origin,
        Some "application/x-www-form-urlencoded",
        Some context,
        Some csrf )
      when origin = t.issuer ->
        Some (context, csrf)
    | _ -> None

  let onboarding_cookie headers =
    let name="__Host-id_onboarding" in
    let parts=List.concat_map (fun (key,value) ->
      if String.lowercase_ascii key="cookie" then String.split_on_char ';' value else []) headers in
    let occurrences=List.filter_map (fun part ->
      match String.index_opt part '=' with
      | None -> if String.trim part=name then Some None else None
      | Some index ->
        if String.trim(String.sub part 0 index)=name then
          Some(Some(String.sub part (index+1) (String.length part-index-1))) else None) parts in
    match occurrences with [Some value] when cookie_token value -> Some value | _ -> None

  let onboarding_page ~deadline (location,_,clock) =
    let valid_budget ()=Mtime.compare (clock ()) deadline < 0 in
    if not(valid_budget ()) then refused 403 else
    match Local_db.open_current ~deadline:(clock,deadline) location with
    | Error _ -> refused 503
    | Ok c ->
      Fun.protect ~finally:(fun () -> ignore(Connection.close c)) (fun () ->
        match Recovery_clock.preflight_with c ~now:Dependencies.now,
          Safe_dependencies.fresh_session (),csrf_draw () with
        | Ok (),Ok browser,Ok csrf when browser<>csrf && valid_budget () ->
          let now=Dependencies.now () in
          if not(Float.is_finite now && now>=0. && now<float_of_int max_int) then refused 403 else
          (match Prelogin.create c ~now:(int_of_float now) ~handle:browser ~csrf with
           | Ok () when valid_budget () ->
             respond 200 ~extra:["Content-Type","text/html; charset=utf-8";
               "Content-Security-Policy","default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
               "Set-Cookie",cookie_attributes "__Host-id_onboarding" browser]
               ("<!doctype html><meta name=viewport content=\"width=device-width\"><title>Accept invitation</title><main><h1>Create your passkey</h1><form id=onboarding method=post action=/onboarding/begin><input type=hidden name=csrf value=\"" ^ html_escape csrf ^
                "\"><label>Invitation <input name=invitation type=password autocomplete=off required></label><button id=begin>Create passkey</button></form><button id=status-check disabled>Check result</button><button id=cancel disabled>Cancel pending registration</button><p id=result aria-live=polite></p><a href=/login>Sign in separately</a></main><script src=/onboarding.js defer></script>")
           | Error Prelogin.Rate_limited | Error Prelogin.Capacity_exhausted -> refused 429
           | Ok () -> refused 409 | Error _ -> refused 403)
        | _ -> refused 403)

  let onboarding_script = {|(() => {
    'use strict';
    const form=document.querySelector('#onboarding'), message=document.querySelector('#result');
    const begin=form.querySelector('#begin'), check=document.querySelector('#status-check'), cancel=document.querySelector('#cancel');
    const csrf=form.elements.csrf.value;
    let bound=null, busy=false;
    const encode=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
    const decode=value=>Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0));
    const paint=()=>{begin.disabled=busy||bound!==null;check.disabled=busy||bound===null;cancel.disabled=busy||bound===null;};
    const post=async(path,fields)=>{
      const response=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-ID-Onboarding':'1'},body:JSON.stringify({csrf,...fields})});
      if(response.status===409){message.textContent='Result uncertain. Check explicitly; do not repeat registration.';throw new Error('uncertain');}
      if(!response.ok) throw new Error('refused');
      return response.json();
    };
    form.addEventListener('submit',async event=>{
      event.preventDefault();if(busy||bound!==null)return;busy=true;paint();
      try{
        const invitation=form.elements.invitation.value;form.elements.invitation.value='';
        const options=await post('/onboarding/begin',{invitation});
        bound={operation:options.operation,binding:options.binding};
        const credential=await navigator.credentials.create({publicKey:{challenge:decode(options.challenge),rp:{id:options.rp_id,name:'Local ID'},user:{id:new TextEncoder().encode(options.subject),name:options.subject,displayName:options.subject},pubKeyCredParams:[{type:'public-key',alg:-7}],authenticatorSelection:{residentKey:'required',requireResidentKey:true,userVerification:'required'},attestation:'none',timeout:60000}});
        await post('/onboarding/finish',{...bound,clientDataJSON:encode(credential.response.clientDataJSON),attestationObject:encode(credential.response.attestationObject)});
        message.textContent='Passkey registered. Sign in separately; registration created no session.';
      }catch(_){if(bound===null)message.textContent='Invitation refused. Ask the administrator.';else message.textContent='Registration not confirmed. Check explicitly; do not repeat.';}
      finally{busy=false;paint();}
    });
    check.addEventListener('click',async()=>{if(busy||bound===null)return;busy=true;paint();try{
      const result=await post('/onboarding/status',bound);
      message.textContent=({completed:'Passkey registered. Sign in separately.',awaiting_registration:'Registration pending. Cancel explicitly if needed.',closed:'Registration closed. Ask the administrator before a new attempt.',unknown:'Result unknown, not proof of rollback. Ask the administrator; do not repeat.'})[result.status]||'Result refused.';
    }catch(_){message.textContent='Result unavailable. Do not repeat registration.';}finally{busy=false;paint();}});
    cancel.addEventListener('click',async()=>{if(busy||bound===null)return;busy=true;paint();try{await post('/onboarding/cancel',bound);message.textContent='Registration cancelled. Ask the administrator before a new attempt.';}catch(_){message.textContent='Cancellation not confirmed. Check explicitly.';}finally{busy=false;paint();}});
    paint();
  })();|}

  type onboarding_error =
    | Onboarding_busy
    | Onboarding_rate_limited
    | Onboarding_indeterminate
    | Onboarding_unavailable
    | Onboarding_refused

  let operator_error = function
    | Local_onboarding.Busy -> Onboarding_busy
    | Local_onboarding.Rate_limited -> Onboarding_rate_limited
    | Local_onboarding.Indeterminate -> Onboarding_indeterminate
    | Local_onboarding.Store_unavailable | Local_onboarding.Entropy_unavailable ->
        Onboarding_unavailable
    | _ -> Onboarding_refused

  let consumer_error = function
    | Consumer_onboarding.Busy -> Onboarding_busy
    | Consumer_onboarding.Rate_limited -> Onboarding_rate_limited
    | Consumer_onboarding.Indeterminate -> Onboarding_indeterminate
    | Consumer_onboarding.Store_unavailable | Consumer_onboarding.Entropy_unavailable ->
        Onboarding_unavailable
    | _ -> Onboarding_refused

  let onboarding_begin ~deadline coordinator ~browser ~csrf ~invitation =
    match coordinator with
    | Operator_onboarding coordinator ->
        Local_onboarding.begin_ ~deadline coordinator ~browser ~csrf ~invitation
        |> Result.map_error operator_error
        |> Result.map (fun (begun : Local_onboarding.begin_result) ->
             (begun.operation, begun.binding, begun.challenge, begun.subject,
              begun.rp_id))
    | Consumer_onboarding coordinator ->
        Consumer_onboarding.begin_ ~deadline coordinator ~browser ~csrf ~invitation
        |> Result.map_error consumer_error
        |> Result.map (fun (begun : Consumer_onboarding.begin_result) ->
             (begun.operation, begun.binding, begun.challenge, begun.subject,
              begun.rp_id))

  let onboarding_finish ~deadline coordinator ~browser ~csrf ~operation
      ~binding ~response =
    match coordinator with
    | Operator_onboarding coordinator ->
        Local_onboarding.finish ~deadline coordinator ~browser ~csrf ~operation
          ~binding ~response |> Result.map_error operator_error
    | Consumer_onboarding coordinator ->
        Consumer_onboarding.finish ~deadline coordinator ~browser ~csrf ~operation
          ~binding ~response |> Result.map_error consumer_error

  let onboarding_cancel ~deadline coordinator ~browser ~csrf ~operation ~binding =
    match coordinator with
    | Operator_onboarding coordinator ->
        Local_onboarding.cancel ~deadline coordinator ~browser ~csrf ~operation
          ~binding |> Result.map_error operator_error
    | Consumer_onboarding coordinator ->
        Consumer_onboarding.cancel ~deadline coordinator ~browser ~csrf ~operation
          ~binding |> Result.map_error consumer_error

  let onboarding_status ~deadline coordinator ~browser ~csrf ~operation ~binding =
    let operator_status = function
      | Local_onboarding.Completed -> "completed"
      | Local_onboarding.Awaiting_registration -> "awaiting_registration"
      | Local_onboarding.Closed -> "closed"
      | Local_onboarding.Unknown -> "unknown"
    in
    let consumer_status = function
      | Consumer_onboarding.Completed -> "completed"
      | Consumer_onboarding.Awaiting_registration -> "awaiting_registration"
      | Consumer_onboarding.Closed -> "closed"
      | Consumer_onboarding.Unknown -> "unknown"
    in
    match coordinator with
    | Operator_onboarding coordinator ->
        Local_onboarding.status ~deadline coordinator ~browser ~csrf ~operation
          ~binding |> Result.map_error operator_error |> Result.map operator_status
    | Consumer_onboarding coordinator ->
        Consumer_onboarding.status ~deadline coordinator ~browser ~csrf ~operation
          ~binding |> Result.map_error consumer_error |> Result.map consumer_status

  let onboarding_post ~deadline coordinator t (req:request) =
    let result action = match action () with
      | Ok response -> response
      | Error Onboarding_busy | Error Onboarding_rate_limited -> refused 429
      | Error Onboarding_indeterminate -> json_response 409 ["status",`String "indeterminate"]
      | Error Onboarding_unavailable -> refused 503
      | Error _ -> refused 403 in
    match header "origin" req.headers,header "content-type" req.headers,
      header "x-id-onboarding" req.headers,onboarding_cookie req.headers,field "csrf" req.fields with
    | Some origin,Some "application/json",Some "1",Some browser,Some csrf
      when origin=t.issuer && cookie_token csrf ->
      let ok fields=Ok(json_response 200 fields) in
      (match req.path with
       | "/onboarding/begin" when exact_fields ["csrf";"invitation"] req.fields ->
         result(fun () -> match onboarding_begin ~deadline coordinator ~browser ~csrf
           ~invitation:(Option.get(field "invitation" req.fields)) with
         | Error error -> Error error
         | Ok (operation,binding,challenge,subject,rp_id) -> ok
             ["operation",`String operation;"binding",`String binding;
              "challenge",`String(base64url challenge);"subject",`String subject;
              "rp_id",`String rp_id])
       | "/onboarding/finish" when exact_fields ["csrf";"operation";"binding";"clientDataJSON";"attestationObject"] req.fields ->
         (match decode_base64url ~max_bytes:2048 (Option.get(field "clientDataJSON" req.fields)),
            decode_base64url ~max_bytes:8192 (Option.get(field "attestationObject" req.fields)) with
          | Some client_data_json,Some attestation_object -> result(fun () ->
            match onboarding_finish ~deadline coordinator ~browser ~csrf
              ~operation:(Option.get(field "operation" req.fields)) ~binding:(Option.get(field "binding" req.fields))
              ~response:{Seuil.client_data_json;attestation_object} with
            | Ok () -> ok ["status",`String "completed"] | Error error -> Error error)
          | _ -> refused 403)
       | ("/onboarding/cancel" | "/onboarding/status") when exact_fields ["csrf";"operation";"binding"] req.fields ->
         let operation=Option.get(field "operation" req.fields) and binding=Option.get(field "binding" req.fields) in
         if req.path="/onboarding/cancel" then result(fun () ->
           match onboarding_cancel ~deadline coordinator ~browser ~csrf ~operation ~binding with
           | Ok () -> ok ["status",`String "closed"] | Error error -> Error error)
         else result(fun () -> match onboarding_status ~deadline coordinator ~browser ~csrf ~operation ~binding with
           | Error error -> Error error | Ok state -> ok ["status",`String state])
       | _ -> refused 403)
    | _ -> refused 403

  let add_post ~deadline coordinator (req : request) =
    let json fields =
      respond 200
        ~extra:[ ("Content-Type", "application/json") ]
        (Yojson.Safe.to_string (`Assoc fields))
    in
    let result f =
      match f () with
      | Ok response -> response
      | Error Local_passkey_add.Busy | Error Local_passkey_add.Rate_limited ->
          refused 429
      | Error Local_passkey_add.Indeterminate ->
          respond 409
            ~extra:[ ("Content-Type", "application/json") ]
            "{\"status\":\"indeterminate\"}"
      | Error Local_passkey_add.Store_unavailable
      | Error Local_passkey_add.Entropy_unavailable
      | Error Local_passkey_add.Clock_refused ->
          refused 503
      | Error _ -> refused 403
    in
    match
      ( header "content-type" req.headers,
        cookie "__Host-id_session" req.headers,
        field "csrf" req.fields )
    with
    | Some "application/json", Some session, Some csrf -> (
        let get key = Option.get (field key req.fields) in
        let decode key max_bytes = decode_base64url ~max_bytes (get key) in
        let bound f =
          match (decode "operation" 32, decode "binding" 32) with
          | Some operation, Some binding
            when String.length operation = 32 && String.length binding = 32 ->
              f operation binding
          | _ -> refused 403
        in
        match req.path with
        | "/passkeys/add/begin" when exact_fields [ "csrf" ] req.fields ->
            result (fun () ->
                Result.map
                  (fun (begun : Local_passkey_add.begin_result) ->
                    json
                      [
                        ("operation", `String (base64url begun.operation));
                        ("binding", `String (base64url begun.binding));
                        ("challenge", `String (base64url begun.challenge));
                        ("rpId", `String begun.rp_id);
                        ( "credentialIds",
                          `List
                            (List.map
                               (fun id -> `String (base64url id))
                               begun.credential_ids) );
                      ])
                  (Local_passkey_add.begin_ ~deadline coordinator ~session ~csrf
                     ~headers:req.headers))
        | "/passkeys/add/authorize"
          when exact_fields
                 [
                   "csrf";
                   "operation";
                   "binding";
                   "credentialId";
                   "clientDataJSON";
                   "authenticatorData";
                   "signature";
                 ]
                 req.fields ->
            bound (fun operation binding ->
                match
                  ( decode "credentialId" 1024,
                    decode "clientDataJSON" 4096,
                    decode "authenticatorData" 4096,
                    decode "signature" 512 )
                with
                | ( Some credential_id,
                    Some client_data_json,
                    Some authenticator_data,
                    Some signature ) ->
                    let assertion : Seuil.assertion =
                      { client_data_json; authenticator_data; signature }
                    in
                    result (fun () ->
                        Result.map
                          (fun (options :
                                 Local_passkey_add.registration_options) ->
                            json
                              [
                                ( "challenge",
                                  `String (base64url options.challenge) );
                                ("userId", `String (base64url options.user_id));
                                ("rpId", `String options.rp_id);
                              ])
                          (Local_passkey_add.authorize ~deadline coordinator
                             ~session ~csrf ~headers:req.headers ~operation
                             ~binding ~credential_id ~assertion))
                | _ -> refused 403)
        | "/passkeys/add/finish"
          when exact_fields
                 [
                   "csrf";
                   "operation";
                   "binding";
                   "clientDataJSON";
                   "attestationObject";
                 ]
                 req.fields ->
            bound (fun operation binding ->
                match
                  (decode "clientDataJSON" 4096, decode "attestationObject" 8192)
                with
                | Some client_data_json, Some attestation_object ->
                    let response : Seuil.registration_response =
                      { client_data_json; attestation_object }
                    in
                    result (fun () ->
                        Result.map
                          (fun () -> json [ ("status", `String "completed") ])
                          (Local_passkey_add.finish ~deadline coordinator
                             ~session ~csrf ~headers:req.headers ~operation
                             ~binding ~response))
                | _ -> refused 403)
        | "/passkeys/add/cancel"
          when exact_fields [ "csrf"; "operation"; "binding" ] req.fields ->
            bound (fun operation binding ->
                result (fun () ->
                    Result.map
                      (fun () -> json [ ("status", `String "closed") ])
                      (Local_passkey_add.cancel ~deadline coordinator ~session
                         ~csrf ~headers:req.headers ~operation ~binding)))
        | "/passkeys/add/status"
          when exact_fields [ "csrf"; "operation"; "binding" ] req.fields ->
            bound (fun operation binding ->
                result (fun () ->
                    Result.map
                      (fun status ->
                        let text =
                          match status with
                          | Local_passkey_add.Unknown -> "unknown"
                          | Awaiting_assertion -> "awaiting_assertion"
                          | Awaiting_registration -> "awaiting_registration"
                          | Completed -> "completed"
                          | Closed -> "closed"
                        in
                        json [ ("status", `String text) ])
                      (Local_passkey_add.status ~deadline coordinator ~session
                         ~csrf ~headers:req.headers ~operation ~binding)))
        | _ -> refused 403)
    | _ -> refused 403

  let session_context ~deadline coordinator t (req : request) =
    if
      header "origin" req.headers <> Some t.issuer
      || header "x-id-session-context" req.headers <> Some "1"
      || header "content-type" req.headers <> Some "application/json"
      || req.fields <> []
    then refused 403
    else
      match Browser_request.session_context_cookies req.headers with
      | None -> refused 401
      | Some (session, csrf) -> (
          match
            Local_passkey_add.check_session_context ~deadline coordinator
              ~session ~csrf ~headers:req.headers
          with
          | Ok () -> json_response 200 [ ("csrf", `String csrf) ]
          | Error
              ( Local_passkey_add.Store_unavailable
              | Local_passkey_add.Indeterminate
              | Local_passkey_add.Clock_refused ) ->
              refused 503
          | Error _ -> refused 403)

  let session_logout ~deadline coordinator t (req : request) =
    if header "origin" req.headers <> Some t.issuer
       || header "x-id-session-logout" req.headers <> Some "1"
       || header "content-type" req.headers <> Some "application/json"
       || List.map fst req.fields <> ["csrf"]
    then refused 403 else
    match Browser_request.session_context_cookies req.headers,
      List.assoc_opt "csrf" req.fields with
    | Some(session,cookie_csrf),Some csrf when csrf=cookie_csrf ->
      (match Local_session_logout.revoke ~deadline coordinator ~session ~csrf ~headers:req.headers with
      | Ok () -> respond 200 ~extra:["Content-Type","application/json";
          "Set-Cookie","__Host-id_session=; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax";
          "Set-Cookie","__Host-id_csrf=; Max-Age=0; Secure; HttpOnly; Path=/; SameSite=Lax"]
          "{\"status\":\"revoked\"}"
      | Error Local_session_logout.Indeterminate ->
          json_response 409 ["status",`String "indeterminate"]
      | Error Local_session_logout.Unavailable -> refused 503
      | Error _ -> refused 403)
    | _ -> refused 403

  let runner_post ~deadline profile t (req : request) =
    if header "origin" req.headers <> Some t.issuer
       || header "x-id-runner-issue" req.headers <> Some "1"
       || header "content-type" req.headers <> Some "application/json"
       || List.sort String.compare (List.map fst req.fields) <> ["csrf";"kind";"runner"]
    then refused 403 else
    match Browser_request.session_context_cookies req.headers,
      List.assoc_opt "csrf" req.fields,List.assoc_opt "runner" req.fields,
      List.assoc_opt "kind" req.fields with
    | Some(session,cookie_csrf),Some csrf,Some alias,Some kind when csrf=cookie_csrf ->
      (match List.find_opt (fun target -> target.alias=alias) profile.targets with
      | None -> refused 403
      | Some target ->
        let scopes = match kind with
          | "launch" -> Some target.launch_scopes
          | "pty" -> Some target.pty_scopes
          | "publish" -> Some target.publish_scopes
          | _ -> None in
        (match scopes with
        | None -> refused 403
        | Some scopes ->
          let _,mono_clock=profile.session_context in
          match Runner_issuance.issue_session_before ~now:mono_clock ~deadline profile.context
            ~client:profile.client ~registration_id:target.registration_id
            ~runner_id:target.runner_id ~owner_subject:profile.owner_subject
            ~browser_origin:t.issuer ~session ~csrf ~headers:req.headers
            ~scopes ~lifetime_seconds:target.lifetime_seconds with
          | Ok token -> json_response 200 ["token",`String token]
          | Error Runner_issuance.Indeterminate -> json_response 409 ["status",`String "indeterminate"]
          | Error Runner_issuance.Unavailable -> refused 503
          | Error _ -> refused 403))
    | _ -> refused 403

  let handle ?deadline t (req : request) =
    try
      if
        req.body_bytes < 0 || req.body_bytes > 16_384
        || List.length req.headers > 32
        || (List.length req.fields
           >
           if
             t.passkey_add <> None && req.method_ = "POST"
             && req.path = "/passkeys/add/authorize"
           then 7
           else 5)
        || List.exists
             (fun (key, value) ->
               String.length key > 64 || String.length value > 8_192)
             req.headers
        || List.exists
             (fun (key, value) ->
               let limit =
                 if
                   req.method_ = "POST"
                   && (req.path = "/onboarding/finish"
                      || req.path = "/enrolment/finish"
                      || req.path = "/passkeys/add/finish")
                   && key = "attestationObject"
                 then 10_923
                 else 8_192
               in
               String.length key > 64 || String.length value > limit)
             req.fields
      then refused 413
      else
        match (req.method_, req.path) with
        | "GET","/onboarding.js" when req.body_bytes=0 && req.fields=[] ->
          (match t.onboarding with None -> refused 404 | Some _ ->
            respond 200 ~extra:["Content-Type","text/javascript; charset=utf-8";
              "Content-Security-Policy","default-src 'none'"] onboarding_script)
        | "GET","/onboarding" when req.body_bytes=0 && req.fields=[] ->
          (match t.onboarding,deadline with
           | None,_ -> refused 404 | Some _,None -> refused 403
           | Some onboarding,Some deadline -> onboarding_page ~deadline onboarding)
        | "POST",("/onboarding/begin"|"/onboarding/finish"|"/onboarding/cancel"|"/onboarding/status") ->
          (match t.onboarding,deadline with
           | None,_ -> refused 404 | Some _,None -> refused 403
           | Some(_,coordinator,_),Some deadline -> onboarding_post ~deadline coordinator t req)
        | "POST", "/session/logout" ->
            (match t.logout,deadline with
            | None,_ -> refused 404
            | Some _,None -> refused 403
            | Some coordinator,Some deadline -> session_logout ~deadline coordinator t req)
        | "POST", "/session/context" -> (
            let context = match t.passkey_add,t.runner with
              | Some context,_ -> Some context
              | None,Some profile -> Some profile.session_context
              | None,None -> None in
            match (context, deadline) with
            | None, _ -> refused 404
            | Some _, None -> refused 403
            | Some (coordinator, _), Some deadline ->
                session_context ~deadline coordinator t req)
        | "POST", "/runner/issue" ->
            (match t.runner,deadline with
            | None,_ -> refused 404
            | Some _,None -> refused 403
            | Some profile,Some deadline -> runner_post ~deadline profile t req)
        | ( "POST",
            ( "/passkeys/add/begin" | "/passkeys/add/authorize"
            | "/passkeys/add/finish" | "/passkeys/add/cancel"
            | "/passkeys/add/status" ) ) -> (
            match (t.passkey_add, deadline) with
            | None, _ -> refused 404
            | Some _, None -> refused 403
            | Some (coordinator, _), Some deadline ->
                add_post ~deadline coordinator req)
        | "GET", "/enrolment.js" when req.body_bytes = 0 && req.fields = [] -> (
            match t.enrolment with
            | None -> refused 404
            | Some _ ->
                respond 200
                  ~extra:
                    [
                      ("Content-Type", "text/javascript; charset=utf-8");
                      ("Content-Security-Policy", "default-src 'none'");
                    ]
                  enrolment_script)
        | "GET", "/enrolment" when req.body_bytes = 0 && req.fields = [] -> (
            match t.enrolment with
            | None -> refused 404
            | Some _ -> (
                match
                  Login.create_browser_context t.login ~fresh_csrf:csrf_draw
                with
                | Ok (context, csrf)
                  when cookie_token context && cookie_token csrf ->
                    respond 200
                      ~extra:
                        [
                          ("Content-Type", "text/html; charset=utf-8");
                          ( "Content-Security-Policy",
                            "default-src 'none'; script-src 'self'; \
                             connect-src 'self'; form-action 'self'; base-uri \
                             'none'; frame-ancestors 'none'" );
                          ( "Set-Cookie",
                            cookie_attributes "__Host-id_enrolment" context );
                        ]
                      ("<!doctype html><title>Enroll passkey</title><form \
                        id=enrolment-form method=post \
                        action=enrolment/begin><input type=hidden name=csrf \
                        value=\"" ^ html_escape csrf
                     ^ "\"><label>Recovery grant <input name=grant \
                        type=password autocomplete=off \
                        required></label><button>Enroll</button></form><p \
                        id=status aria-live=polite></p><script \
                        src=enrolment.js defer></script>")
                | Ok _ -> refused 503
                | Error Login.Context_error.Rate_limited
                | Error Login.Context_error.Capacity_exhausted ->
                    refused 429
                | Error _ -> refused 503))
        | "POST", "/enrolment/begin" -> (
            match t.enrolment with
            | None -> refused 404
            | Some enrolment -> enrolment_begin t enrolment req)
        | "POST", "/enrolment/finish" -> (
            match t.enrolment with
            | None -> refused 404
            | Some enrolment -> enrolment_finish t enrolment req)
        | "GET", "/login" when req.body_bytes = 0 && req.fields = [] -> (
            match
              Login.create_browser_context t.login ~fresh_csrf:csrf_draw
            with
            | Ok (context, csrf) when cookie_token context && cookie_token csrf
              ->
                respond 200
                  ~extra:
                    [
                      ("Content-Type", "text/html; charset=utf-8");
                      ( "Content-Security-Policy",
                        "default-src 'none'; form-action 'self'; base-uri \
                         'none'; frame-ancestors 'none'" );
                      ( "Set-Cookie",
                        cookie_attributes "__Host-id_prelogin" context );
                    ]
                  ("<!doctype html><form method=post \
                    action=/assertion/begin><input type=hidden name=csrf \
                    value=\"" ^ html_escape csrf ^ "\"></form>")
            | Ok _ -> refused 503
            | Error Login.Context_error.Rate_limited
            | Error Login.Context_error.Capacity_exhausted ->
                refused 429
            | Error _ -> refused 503)
        | "POST", "/assertion/begin" -> (
            match post_context t req with
            | Some (context, csrf) when exact_fields [ "csrf" ] req.fields -> (
                match Login.begin_browser_context t.login ~context ~csrf with
                | Ok challenge ->
                    respond 200
                      ~extra:[ ("Content-Type", "application/octet-stream") ]
                      challenge
                | Error _ -> refused 403)
            | _ -> refused 403)
        | "POST", "/assertion/finish" -> (
            match post_context t req with
            | Some (context, csrf)
              when exact_fields
                     [
                       "csrf";
                       "credential_id";
                       "client_data_json";
                       "authenticator_data";
                       "signature";
                     ]
                     req.fields -> (
                let get key = Option.get (field key req.fields) in
                let credential_id = get "credential_id" in
                let client_data_json = get "client_data_json" in
                let authenticator_data = get "authenticator_data" in
                let signature = get "signature" in
                if
                  String.length credential_id > 1_024
                  || String.length client_data_json > 4_096
                  || String.length authenticator_data > 4_096
                  || String.length signature > 512
                then refused 413
                else
                  let assertion : Seuil.assertion =
                    { client_data_json; authenticator_data; signature }
                  in
                  match
                    Login.finish_browser_context t.login ~context ~csrf
                      ~credential_id ~assertion ~fresh_csrf:csrf_draw
                  with
                  | Ok (session, session_csrf)
                    when cookie_token session && cookie_token session_csrf ->
                      respond 200
                        ~extra:
                          ([
                             ("Content-Type", "text/plain; charset=utf-8");
                             ( "Set-Cookie",
                               cookie_attributes "__Host-id_session" session );
                             ( "Set-Cookie",
                               cookie_attributes "__Host-id_prelogin" ""
                               ^ "; Max-Age=0" );
                           ]
                          @
                          if t.passkey_add = None && t.runner = None then []
                          else
                            [
                              ( "Set-Cookie",
                                cookie_attributes "__Host-id_csrf" session_csrf
                              );
                            ])
                        session_csrf
                  | Ok _ -> refused 503
                  | Error _ -> refused 403)
            | _ -> refused 403)
        | "GET", "/whoami" when req.body_bytes = 0 && req.fields = [] -> (
            match cookie "__Host-id_session" req.headers with
            | None -> refused 401
            | Some session -> (
                match Login.whoami t.login ~session with
                | Ok subject ->
                    respond 200
                      ~extra:[ ("Content-Type", "text/plain; charset=utf-8") ]
                      subject
                | Error _ -> refused 401))
        | _ -> refused 404
    with
    | error
    when match error with Sys.Break | Out_of_memory -> false | _ -> true
    ->
      refused 503
end
