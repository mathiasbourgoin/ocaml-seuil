let () =
  exit (Seuil_online_operator_internal.Online_operator.provision_command
    ~checkpoint:false Sys.argv)
