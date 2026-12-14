module A = Activation_admission
type error = Busy | Closed | Deadline
type task = Run of (unit -> unit)
type queue = {
  capacity : int; mutable retained : int; permit : Eio.Semaphore.t;
  closed : unit Eio.Promise.t; close_queue : unit Eio.Promise.u;
}
type 's t = {
  owner : Domain.id; owner_thread : int; admission : A.t; sw : Eio.Switch.t;
  mutex : Mutex.t; condition : Condition.t;
  mutable task : task option; mutable stopping : bool;
  mutable cleanup : task option; mutable cleanup_requested : bool;
  mutable cleaning : bool;
  mutable submit : (( 's -> unit) -> unit);
  ended : (unit, exn * Printexc.raw_backtrace) result Eio.Promise.t;
  queue : queue option;
}
type 's job = { worker : 's t; admission_job : A.job;
  mutable pending : (unit, exn * Printexc.raw_backtrace) result Eio.Promise.t option;
  mutable release_queue : (unit -> unit) option }
let locked t f = Mutex.lock t.mutex;
  Fun.protect ~finally:(fun () -> Mutex.unlock t.mutex) f
let owns t = Domain.self ()=t.owner && Thread.id (Thread.self ())=t.owner_thread
let within mono_clock deadline f =
  if Mtime.compare (Eio.Time.Mono.now mono_clock) deadline >= 0 then raise Eio.Time.Timeout;
  Eio.Fiber.first f (fun () -> Eio.Time.Mono.sleep_until mono_clock deadline; raise Eio.Time.Timeout)
let captured f = try Ok (f ()) with exn -> Error (exn, Printexc.get_raw_backtrace ())
let restore = function Ok value -> value | Error (exn,bt) -> Printexc.raise_with_backtrace exn bt
let protect_cleanup ~finally operation =
  let primary=captured operation in
  let cleanup=captured finally in
  match primary with
  | Error _ -> restore primary
  | Ok value -> ignore (restore cleanup); value
let stop t =
  locked t (fun () -> t.stopping <- true; Condition.signal t.condition);
  Option.iter(fun queue->if Eio.Promise.peek queue.closed=None then
    Eio.Promise.resolve queue.close_queue())t.queue
let background t f = Eio.Fiber.fork ~sw:t.sw (fun () -> Eio.Cancel.protect f)
let configure_with admission_constructor ~queue_capacity ~sw ~mono_clock ~deadline ~initialize ~dispose =
  Eio.Switch.check sw;
  if Mtime.compare (Eio.Time.Mono.now mono_clock) deadline >= 0 then Error Deadline else
  match admission_constructor () with Error () -> Error Busy | Ok admission ->
  let initial = match A.begin_job admission with Ok job -> job | Error () -> assert false in
  let initialized,resolve_initialized = Eio.Promise.create () in
  let ended,resolve_ended = Eio.Promise.create () in
  let queue=Option.map(fun capacity->
    let closed,close_queue=Eio.Promise.create() in
    {capacity;retained=0;permit=Eio.Semaphore.make 1;closed;close_queue})queue_capacity in
  let t = {owner=Domain.self (); owner_thread=Thread.id (Thread.self ()); admission; sw; mutex=Mutex.create ();
    condition=Condition.create (); task=None; stopping=false;
    cleanup=None; cleanup_requested=false; cleaning=false;
    submit=(fun _ -> invalid_arg "worker not initialized"); ended;queue} in
  let thread () =
    let outcome = captured (fun () ->
      let state = initialize () in
      Fun.protect ~finally:(fun () -> dispose state) (fun () ->
        t.submit <- (fun operation -> operation state);
        Eio.Promise.resolve resolve_initialized (Ok ());
        let rec loop () =
          let task = locked t (fun () ->
            while t.task=None && t.cleanup=None && not t.stopping do Condition.wait t.condition t.mutex done;
            match t.task with
            | Some task -> t.task <- None; Some task
            | None -> match t.cleanup with
              | Some cleanup -> t.cleanup <- None; t.cleaning <- true; Some cleanup
              | None -> None) in
          match task with None -> () | Some (Run task) -> task (); loop () in
        loop ())) in
    if Eio.Promise.peek initialized=None then Eio.Promise.resolve resolve_initialized outcome;
    Eio.Promise.resolve resolve_ended outcome in
  (try ignore (Thread.create thread ()) with exn ->
    A.close admission; A.finish_job admission initial; raise exn);
  Eio.Switch.on_release sw (fun () ->
    let drain_job=match A.begin_job admission with Ok job -> Some job | Error () -> None in
    A.close admission; stop t;
    let outcome=Eio.Promise.await ended in
    Option.iter (A.finish_job admission) drain_job;
    restore outcome);
  let abort ~propagate_late () = A.cancel admission initial; A.close admission; stop t;
    background t (fun () ->
      let outcome=Eio.Promise.await ended in A.finish_job admission initial;
      if propagate_late then restore outcome) in
  match captured (fun () -> within mono_clock deadline (fun () -> restore (Eio.Promise.await initialized))) with
  | Ok () -> A.finish_job admission initial; Ok t
  | Error (Eio.Time.Timeout,_) -> abort ~propagate_late:true (); Error Deadline
  | Error (exn,bt) ->
    let observed=match Eio.Promise.peek initialized with
      | Some (Error (actual,_)) -> actual==exn | _ -> false in
    abort ~propagate_late:(not observed) (); Printexc.raise_with_backtrace exn bt
let configure ~sw ~mono_clock ~deadline ~initialize ~dispose =
  configure_with A.configure ~queue_capacity:None ~sw ~mono_clock ~deadline ~initialize ~dispose
let configure_owned ~sw ~mono_clock ~deadline ~initialize ~dispose =
  configure_with A.configure_owned ~queue_capacity:None ~sw ~mono_clock ~deadline ~initialize ~dispose
let configure_queued ~sw ~mono_clock ~deadline ~max_pending_jobs ~initialize ~dispose =
  if max_pending_jobs<1 || max_pending_jobs>16 then Error Closed else
  configure_with A.configure ~queue_capacity:(Some max_pending_jobs)
    ~sw ~mono_clock ~deadline ~initialize ~dispose
let finish job =
  let t = job.worker in
  let drain () =
    let pending=Option.map Eio.Promise.await job.pending in
    let ended=if t.stopping then Some (Eio.Promise.await t.ended) else None in
    A.finish_job t.admission job.admission_job;
    let release=job.release_queue in job.release_queue<-None;
    Option.iter(fun release->release())release;
    Option.iter (fun outcome -> restore outcome) pending;
    Option.iter (fun outcome -> restore outcome) ended in
  if job.pending=None && not t.stopping then drain () else (
    A.cancel t.admission job.admission_job; background t drain)
let with_job_using t ~mono_clock ~deadline ~release_queue ~on_admit operation =
  if not (owns t) || t.stopping then Error Closed else
  if Mtime.compare (Eio.Time.Mono.now mono_clock) deadline >= 0 then Error Deadline else
  match A.begin_job t.admission with Error () -> Error Busy | Ok admission_job ->
  let job = {worker=t; admission_job; pending=None;release_queue} in
  protect_cleanup ~finally:(fun () -> finish job) (fun () ->
    on_admit();
    try within mono_clock deadline (fun () ->
      let value=operation job in
      if A.publishable t.admission admission_job &&
        Mtime.compare (Eio.Time.Mono.now mono_clock) deadline < 0 then Ok value
      else Error Deadline)
    with Eio.Time.Timeout -> A.cancel t.admission admission_job; Error Deadline)
let with_job t ~mono_clock ~deadline operation =
  match t.queue with Some _->Error Closed|None->
    with_job_using t ~mono_clock ~deadline ~release_queue:None ~on_admit:ignore operation
let with_job_queued t ~mono_clock ~deadline operation =
  if not(owns t) || t.stopping then Error Closed else
  if Mtime.compare(Eio.Time.Mono.now mono_clock)deadline>=0 then Error Deadline else
  match t.queue with
  |None->Error Closed
  |Some queue when queue.retained>=queue.capacity->Error Busy
  |Some queue->
    queue.retained<-queue.retained+1;
    let retained=ref true and acquired=ref false and transferred=ref false in
    let release()=if !retained then (
      retained:=false;queue.retained<-queue.retained-1;
      if !acquired then Eio.Semaphore.release queue.permit) in
    protect_cleanup ~finally:(fun()->if not !transferred then release())(fun()->
      try within mono_clock deadline(fun()->Eio.Fiber.first
        (fun()->Eio.Semaphore.acquire queue.permit;acquired:=true;
          with_job_using t ~mono_clock ~deadline ~release_queue:(Some release)
            ~on_admit:(fun()->transferred:=true) operation)
        (fun()->Eio.Promise.await queue.closed;Error Closed))
      with Eio.Time.Timeout->Error Deadline)
let submit job ~mono_clock ~deadline operation =
  let t=job.worker in
  if not (owns t) || not (A.publishable t.admission job.admission_job)
     || job.pending<>None then Error Closed else
  if Mtime.compare (Eio.Time.Mono.now mono_clock) deadline >= 0 then Error Deadline else
  let result,resolve = Eio.Promise.create () in
  let done_,resolve_done = Eio.Promise.create () in
  job.pending <- Some done_;
  let accepted = locked t (fun () ->
    if t.stopping || t.task<>None || t.cleanup<>None || t.cleaning then false else (
      t.task <- Some (Run (fun () ->
        let outcome=captured (fun () ->
          let answer=ref None in t.submit (fun state -> answer := Some (operation state));
          match !answer with Some answer -> answer | None -> assert false) in
        Eio.Promise.resolve resolve outcome;
        Eio.Promise.resolve resolve_done (Result.map (fun _ -> ()) outcome)));
      Condition.signal t.condition; true)) in
  if not accepted then (job.pending <- None; Error Closed) else
  try
    let outcome=within mono_clock deadline (fun () -> Eio.Promise.await result) in
    ignore (Eio.Promise.await done_); job.pending <- None;
    if A.publishable t.admission job.admission_job then Ok (restore outcome) else Error Deadline
  with Eio.Time.Timeout -> A.cancel t.admission job.admission_job; Error Deadline
let after_current t operation =
  if not (owns t) then Error Closed else
  locked t (fun () ->
    if t.stopping || t.cleanup_requested then Error Closed else (
      t.cleanup_requested <- true;
      t.cleanup <- Some (Run (fun () ->
        match captured (fun () -> t.submit operation) with
        | Ok () -> locked t (fun () -> t.cleaning <- false)
        | Error _ as outcome ->
          A.close t.admission; stop t; restore outcome));
      Condition.signal t.condition;
      Ok ()))
let close t ~mono_clock ~deadline =
  if not (owns t) then Error Closed else
  let drain_job=match A.begin_job t.admission with Ok job -> Some job | Error () -> None in
  A.close t.admission; stop t;
  Option.iter (fun job -> background t (fun () ->
    let outcome=Eio.Promise.await t.ended in A.finish_job t.admission job; restore outcome)) drain_job;
  try within mono_clock deadline (fun () ->
    let outcome=Eio.Promise.await t.ended in
    Option.iter (A.finish_job t.admission) drain_job;
    restore outcome); Ok ()
  with Eio.Time.Timeout -> Error Deadline
