FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
ENV PATH=/usr/local/lib/nodejs/current/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git tzdata python3 bash procps \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 987 kincli \
 && useradd -u 999 -g 987 -d /home/kincli -m -s /bin/bash kincli \
 && echo "ubuntu-24.04" > /etc/kin-os \
 && echo "claude-code=2.1.293" > /etc/kin-claude \
 && cp -L /usr/lib/os-release /etc/.os-release.reg \
 && rm -f /etc/os-release \
 && mv -f /etc/.os-release.reg /etc/os-release \
 && rm -f /etc/localtime /etc/timezone \
 && cp -L /usr/share/zoneinfo/UTC /etc/localtime \
 && printf '%s\n' 'UTC' > /etc/timezone \
 && chmod 0644 /etc/os-release /etc/localtime /etc/timezone

LABEL org.vm2api.regular-etc-targets="1"

WORKDIR /home/kincli
USER kincli
CMD ["sleep", "infinity"]
