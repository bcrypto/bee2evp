#!/usr/bin/env bash
if [ -n "$ZSH_VERSION" ]; then
    SCRIPT_PATH="${(%):-%x}"
else
    SCRIPT_PATH="${BASH_SOURCE[-1]}"
fi

bee2evp=$(cd "$(dirname "$SCRIPT_PATH")/.." && pwd)
echo $bee2evp
build_root=$bee2evp/build
local=${BEE2EVP_INSTALL_DIR:-$build_root/local}
lib_path=$local/lib

link_opt=false
run_opt=true

case $1 in
    -l)
      link_opt=true
      run_opt=false
      ;;
    -r)
      link_run=false
      run_opt=true
      ;;
    -a)
      link_opt=true
      run_opt=true
      ;;
esac

if $run_opt; then
  export PATH=$local/bin:$PATH
  export OPENSSL_CONF=$local/openssl.cnf
  export LD_LIBRARY_PATH=$lib_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
fi
if $link_opt; then
  export CPPFLAGS=-I$local/include $CPPFLAGS
  export LDFLAGS=-L$lib_path $LDFLAGS
fi
