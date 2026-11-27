#!/bin/sh
# Runs inside a fresh lab VM (Ubuntu 24.04), as root.  setup-vm.sh copies
# it over and starts it; you can also run it by hand: sudo ./inside-vm-setup.sh
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update
apt-get -qq install -y build-essential python3-venv tpm2-tools \
    iperf3 fio cryptsetup jq >/dev/null
# Ubuntu 24.04 ships cryptography 41, which refuses AMD's certificates
# (chapter 10 tells the story), so the book's Python code uses its own.
python3 -m venv /opt/book
/opt/book/bin/pip -q install "cryptography==50.0.2"
# A wrapper, not a symlink: Python finds its venv from the path it was
# started by, and /usr/local/bin has no pyvenv.cfg.
cat > /usr/local/bin/bookpy.new <<'END'
#!/bin/sh
exec /opt/book/bin/python "$@"
END
chmod +x /usr/local/bin/bookpy.new
mv -f /usr/local/bin/bookpy.new /usr/local/bin/bookpy
echo "$(hostname -s): $(bookpy -c 'import cryptography as c; print("cryptography", c.__version__)')"
