# naqb/whatweb:0.5.5 — web technology fingerprinter.
FROM ruby:3.2-slim
# Only WhatWeb's runtime gems are needed; the Gemfile's development/test group pulls rubocop (and its
# native `racc`/`parser` chain), which would need a C toolchain just to run a scanner. Skip that group
# so the image stays slim and builds without build-essential.
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates build-essential \
 && git clone --depth 1 --branch v0.5.5 https://github.com/urbanadventurer/WhatWeb.git /opt/whatweb \
 && (cd /opt/whatweb && bundle config set --local without 'development test' && bundle install) \
 && ln -s /opt/whatweb/whatweb /usr/local/bin/whatweb \
 && apt-get purge -y git build-essential && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
RUN useradd -u 10001 -m scan
USER scan
ENTRYPOINT ["whatweb"]
